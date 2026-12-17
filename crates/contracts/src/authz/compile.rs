//! Strict IAM JSON policy parser, compiler, bounds validator, and linter.

use super::{
    branch::{CONDITION_KEY_BRANCH_ID, MAIN_BRANCH_NAME},
    condition::{
        BaseOp, CompiledCondition, CompiledConditionValue, ConditionKey, ConditionOp, SetQualifier,
    },
    policy::{
        CompiledActionPattern, CompiledPolicy, CompiledStatement, Effect, LintIssue, LintReport,
        LintSeverity, POLICY_VERSION, PolicyBounds, PolicyKind, PrincipalMatcher,
    },
    vars::{TemplateContext, VarTemplate},
};
use crate::iam_actions::is_valid_action_pattern;
use model::{Error, Result};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
struct RawDocument {
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    id: Option<String>,
    statement: OneOrMore<RawStatement>,
}

#[derive(Clone, Deserialize)]
#[serde(untagged)]
enum OneOrMore<T> {
    One(T),
    Many(Vec<T>),
}

impl<T> OneOrMore<T> {
    fn into_vec(self) -> Vec<T> {
        match self {
            Self::One(v) => vec![v],
            Self::Many(v) => v,
        }
    }
}

#[derive(Clone, Deserialize)]
#[serde(untagged)]
enum RawPrincipal {
    Wildcard(String),
    Map(BTreeMap<String, OneOrMore<String>>),
}

#[derive(Clone, Deserialize)]
#[serde(untagged)]
enum RawScalar {
    Str(String),
    Bool(bool),
    Int(i64),
    Float(f64),
}

impl RawScalar {
    fn into_string(self) -> Result<String> {
        match self {
            Self::Str(s) => Ok(s),
            Self::Bool(b) => Ok(if b { "true" } else { "false" }.to_owned()),
            Self::Int(i) => Ok(i.to_string()),
            Self::Float(f) => {
                if !f.is_finite() {
                    return Err(Error::InvalidArgument(
                        "condition numeric value must be finite".into(),
                    ));
                }
                Ok(f.to_string())
            }
        }
    }
}

type RawConditionMap = BTreeMap<String, BTreeMap<String, OneOrMore<RawScalar>>>;

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
struct RawStatement {
    #[serde(default)]
    sid: Option<String>,
    effect: Effect,
    #[serde(default)]
    action: Option<OneOrMore<String>>,
    #[serde(default)]
    not_action: Option<OneOrMore<String>>,
    #[serde(default)]
    resource: Option<OneOrMore<String>>,
    #[serde(default)]
    not_resource: Option<OneOrMore<String>>,
    #[serde(default)]
    principal: Option<RawPrincipal>,
    #[serde(default)]
    not_principal: Option<RawPrincipal>,
    #[serde(default)]
    condition: Option<RawConditionMap>,
}

/// Parse, validate against `kind` bounds and grammar rules, and compile an IAM JSON policy.
pub fn compile_policy(json: &str, kind: PolicyKind) -> Result<CompiledPolicy> {
    let bounds = kind.bounds();
    if json.len() > bounds.max_json_bytes {
        return Err(Error::InvalidArgument(
            "IAM policy JSON exceeds maximum size for document kind".into(),
        ));
    }
    let doc: RawDocument = serde_json::from_str(json).map_err(|e| {
        Error::InvalidArgument(format!("invalid IAM policy JSON syntax or fields: {e}").into())
    })?;
    let version = match doc.version {
        Some(v) if v == POLICY_VERSION => v,
        Some(v) => {
            return Err(Error::InvalidArgument(
                format!("unsupported IAM policy Version '{v}'").into(),
            ));
        }
        None => POLICY_VERSION.to_owned(),
    };
    if let Some(ref id) = doc.id
        && (id.is_empty() || id.len() > 256 || id.chars().any(char::is_control))
    {
        return Err(Error::InvalidArgument("invalid IAM policy Id".into()));
    }
    let raw_stmts = doc.statement.into_vec();
    if raw_stmts.is_empty() || raw_stmts.len() > bounds.max_statements {
        return Err(Error::InvalidArgument(
            "IAM policy Statement count out of bounds".into(),
        ));
    }
    let mut statements = Vec::with_capacity(raw_stmts.len());
    for raw in raw_stmts {
        statements.push(compile_statement(raw, kind, bounds)?);
    }
    Ok(CompiledPolicy {
        version,
        id: doc.id,
        kind,
        statements,
    })
}

fn compile_statement(
    raw: RawStatement,
    kind: PolicyKind,
    bounds: PolicyBounds,
) -> Result<CompiledStatement> {
    if let Some(ref sid) = raw.sid
        && (sid.len() > bounds.max_sid_bytes || sid.chars().any(char::is_control))
    {
        return Err(Error::InvalidArgument(
            "IAM policy Sid exceeds maximum length or contains control characters".into(),
        ));
    }
    let (negated_actions, raw_actions) = match (raw.action, raw.not_action) {
        (Some(a), None) => (false, a.into_vec()),
        (None, Some(na)) => (true, na.into_vec()),
        (Some(_), Some(_)) => {
            return Err(Error::InvalidArgument(
                "Action and NotAction are mutually exclusive".into(),
            ));
        }
        (None, None) => {
            return Err(Error::InvalidArgument(
                "statement requires Action or NotAction".into(),
            ));
        }
    };
    let actions = compile_actions(raw_actions, kind, bounds)?;

    let (negated_resources, raw_resources) = match (raw.resource, raw.not_resource) {
        (Some(r), None) => (false, r.into_vec()),
        (None, Some(nr)) => (true, nr.into_vec()),
        (Some(_), Some(_)) => {
            return Err(Error::InvalidArgument(
                "Resource and NotResource are mutually exclusive".into(),
            ));
        }
        (None, None) => {
            if kind == PolicyKind::RoleTrust {
                (false, vec!["*".to_owned()])
            } else {
                return Err(Error::InvalidArgument(
                    "statement requires Resource or NotResource".into(),
                ));
            }
        }
    };
    let resources = compile_resources(raw_resources, bounds)?;

    let (negated_principal, principal) =
        compile_principal_fields(raw.principal, raw.not_principal, raw.effect, kind)?;

    let conditions = match raw.condition {
        Some(cond_map) => compile_conditions(cond_map, raw.effect, kind, bounds)?,
        None => Vec::new(),
    };

    Ok(CompiledStatement {
        sid: raw.sid,
        effect: raw.effect,
        actions,
        negated_actions,
        resources,
        negated_resources,
        principal,
        negated_principal,
        conditions,
    })
}

fn compile_actions(
    raw_actions: Vec<String>,
    kind: PolicyKind,
    bounds: PolicyBounds,
) -> Result<Vec<CompiledActionPattern>> {
    if raw_actions.is_empty() || raw_actions.len() > bounds.max_actions_per_stmt {
        return Err(Error::InvalidArgument(
            "IAM statement action count out of bounds".into(),
        ));
    }
    let mut out = Vec::with_capacity(raw_actions.len());
    for action in raw_actions {
        if action.is_empty()
            || action.len() > bounds.max_action_bytes
            || action.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(Error::InvalidArgument("invalid IAM action string".into()));
        }
        if action.contains("${") {
            return Err(Error::InvalidArgument(
                "policy variables are forbidden in Action/NotAction".into(),
            ));
        }
        if !is_valid_action_pattern(&action) {
            return Err(Error::InvalidArgument(
                format!("unknown or invalid IAM action '{action}'").into(),
            ));
        }
        if kind == PolicyKind::RoleTrust {
            let lower = action.to_ascii_lowercase();
            let allowed_sts = matches!(
                lower.as_str(),
                "sts:assumerole" | "sts:assumerolewithwebidentity" | "sts:tagsession" | "sts:*"
            );
            if !allowed_sts {
                return Err(Error::InvalidArgument(
                    format!("RoleTrust policy only permits sts:* actions, got '{action}'").into(),
                ));
            }
        }
        out.push(CompiledActionPattern::compile(&action));
    }
    Ok(out)
}

fn compile_resources(raw_resources: Vec<String>, bounds: PolicyBounds) -> Result<Vec<VarTemplate>> {
    if raw_resources.is_empty() || raw_resources.len() > bounds.max_resources_per_stmt {
        return Err(Error::InvalidArgument(
            "IAM statement resource count out of bounds".into(),
        ));
    }
    let mut out = Vec::with_capacity(raw_resources.len());
    for resource in raw_resources {
        if resource.is_empty()
            || resource.len() > bounds.max_resource_bytes
            || resource.chars().any(char::is_control)
        {
            return Err(Error::InvalidArgument("invalid IAM resource string".into()));
        }
        if resource != "*" && !resource.starts_with("arn:") {
            return Err(Error::InvalidArgument(
                format!("IAM resource must be '*' or an ARN, got '{resource}'").into(),
            ));
        }
        out.push(VarTemplate::compile(&resource, TemplateContext::PathOrArn)?);
    }
    Ok(out)
}

fn compile_principal_fields(
    principal: Option<RawPrincipal>,
    not_principal: Option<RawPrincipal>,
    effect: Effect,
    kind: PolicyKind,
) -> Result<(bool, Option<PrincipalMatcher>)> {
    match (principal, not_principal) {
        (Some(_), Some(_)) => Err(Error::InvalidArgument(
            "Principal and NotPrincipal are mutually exclusive".into(),
        )),
        (None, None) => {
            if kind.supports_principal() {
                Err(Error::InvalidArgument(
                    "Resource and RoleTrust policies require Principal or NotPrincipal".into(),
                ))
            } else {
                Ok((false, None))
            }
        }
        (Some(p), None) => {
            if !kind.supports_principal() {
                return Err(Error::InvalidArgument(
                    "Principal is only permitted in Resource and RoleTrust policies".into(),
                ));
            }
            Ok((false, Some(compile_principal_spec(p)?)))
        }
        (None, Some(np)) => {
            if !kind.supports_principal() {
                return Err(Error::InvalidArgument(
                    "NotPrincipal is only permitted in Resource and RoleTrust policies".into(),
                ));
            }
            if effect != Effect::Deny {
                return Err(Error::InvalidArgument(
                    "NotPrincipal is restricted to Effect: Deny".into(),
                ));
            }
            Ok((true, Some(compile_principal_spec(np)?)))
        }
    }
}

fn compile_principal_spec(raw: RawPrincipal) -> Result<PrincipalMatcher> {
    match raw {
        RawPrincipal::Wildcard(s) => {
            if s == "*" {
                Ok(PrincipalMatcher::AnyAuthenticated)
            } else {
                Err(Error::InvalidArgument(
                    "string Principal must be '*'".into(),
                ))
            }
        }
        RawPrincipal::Map(map) => {
            if map.is_empty() {
                return Err(Error::InvalidArgument(
                    "Principal map cannot be empty".into(),
                ));
            }
            let mut allow_anonymous = false;
            let mut gamja_or_aws = Vec::new();
            let mut federated = Vec::new();
            let mut service = Vec::new();
            for (k, vals) in map {
                let items = vals.into_vec();
                if items.is_empty() || items.len() > 64 {
                    return Err(Error::InvalidArgument(
                        "Principal value list must contain 1..=64 entries".into(),
                    ));
                }
                for item in &items {
                    if item.is_empty() || item.len() > 512 || item.chars().any(char::is_control) {
                        return Err(Error::InvalidArgument("invalid Principal entry".into()));
                    }
                }
                match k.as_str() {
                    "Gamja" | "AWS" => {
                        for item in items {
                            if item == "anonymous" {
                                allow_anonymous = true;
                            } else {
                                gamja_or_aws.push(item);
                            }
                        }
                    }
                    "Federated" => {
                        federated.extend(items);
                    }
                    "Service" => {
                        service.extend(items);
                    }
                    other => {
                        return Err(Error::InvalidArgument(
                            format!("unsupported Principal key '{other}'").into(),
                        ));
                    }
                }
            }
            Ok(PrincipalMatcher::Explicit {
                allow_anonymous,
                gamja_or_aws,
                federated,
                service,
            })
        }
    }
}

fn compile_conditions(
    cond_map: RawConditionMap,
    effect: Effect,
    kind: PolicyKind,
    bounds: PolicyBounds,
) -> Result<Vec<CompiledCondition>> {
    let mut compiled = Vec::new();
    for (op_raw, key_map) in cond_map {
        let op = ConditionOp::parse(&op_raw)?;
        if key_map.is_empty() {
            return Err(Error::InvalidArgument(
                "condition operator block cannot be empty".into(),
            ));
        }
        for (key_raw, values_raw) in key_map {
            if compiled.len() >= bounds.max_ops_per_stmt {
                return Err(Error::InvalidArgument(
                    "IAM statement condition operator count exceeds limit".into(),
                ));
            }
            let key = ConditionKey::parse(&key_raw)?;
            if key == ConditionKey::GamjaBranchId {
                match kind {
                    PolicyKind::Managed
                    | PolicyKind::Inline
                    | PolicyKind::Boundary
                    | PolicyKind::Resource
                    | PolicyKind::Session => {}
                    PolicyKind::RoleTrust => {
                        return Err(Error::InvalidArgument(
                            format!(
                                "{CONDITION_KEY_BRANCH_ID} is not permitted in RoleTrust policies"
                            )
                            .into(),
                        ));
                    }
                }
                if effect != Effect::Allow {
                    return Err(Error::InvalidArgument(
                        format!(
                            "{CONDITION_KEY_BRANCH_ID} is only permitted in Effect: Allow statements (the key is absent on unsigned, historical, and unsupported requests)"
                        )
                        .into(),
                    ));
                }
                if op
                    != (ConditionOp {
                        base: BaseOp::StringEquals,
                        set: SetQualifier::Single,
                        if_exists: false,
                    })
                {
                    return Err(Error::InvalidArgument(
                        format!(
                            "{CONDITION_KEY_BRANCH_ID} requires exact StringEquals without wildcards, negation, set qualifiers, or IfExists"
                        )
                        .into(),
                    ));
                }
            }
            let scalars = values_raw.into_vec();
            if scalars.is_empty() || scalars.len() > bounds.max_values_per_op {
                return Err(Error::InvalidArgument(
                    "IAM condition value count out of bounds".into(),
                ));
            }
            let mut values = Vec::with_capacity(scalars.len());
            for scalar in scalars {
                let s = scalar.into_string()?;
                if s.len() > 2048 || s.chars().any(char::is_control) {
                    return Err(Error::InvalidArgument("invalid IAM condition value".into()));
                }
                if key == ConditionKey::GamjaBranchId {
                    crate::validation::validate_branch_id(&s).map_err(|_| {
                        Error::InvalidArgument(
                            format!(
                                "{CONDITION_KEY_BRANCH_ID} value must be an exact literal BranchId"
                            )
                            .into(),
                        )
                    })?;
                    if s == MAIN_BRANCH_NAME {
                        return Err(Error::InvalidArgument(
                            format!("{CONDITION_KEY_BRANCH_ID} cannot match '{MAIN_BRANCH_NAME}'")
                                .into(),
                        ));
                    }
                }
                values.push(CompiledConditionValue::compile(op.base, &key, &s)?);
            }
            compiled.push(CompiledCondition { op, key, values });
        }
    }
    Ok(compiled)
}

/// Lint an IAM JSON policy document for `?validate=true` endpoints and CLI checks.
pub fn lint_policy(json: &str, kind: PolicyKind) -> LintReport {
    let mut issues = Vec::new();
    let compiled = match compile_policy(json, kind) {
        Ok(p) => p,
        Err(err) => {
            issues.push(LintIssue {
                severity: LintSeverity::Error,
                code: "compile_error".into(),
                message: err.to_string(),
                statement_index: None,
            });
            return LintReport {
                valid: false,
                issues,
            };
        }
    };

    if let Ok(val) = serde_json::from_str::<serde_json::Value>(json)
        && val.get("Version").is_none()
    {
        issues.push(LintIssue {
            severity: LintSeverity::Warning,
            code: "missing_version".into(),
            message: format!("Policy omits explicit Version '{POLICY_VERSION}'"),
            statement_index: None,
        });
    }

    let bounds = kind.bounds();
    if json.len() * 5 > bounds.max_json_bytes * 4 {
        issues.push(LintIssue {
            severity: LintSeverity::Warning,
            code: "near_size_limit".into(),
            message: "Policy JSON exceeds 80% of maximum allowed bytes".into(),
            statement_index: None,
        });
    }

    let mut seen_sids = BTreeSet::new();
    for (idx, stmt) in compiled.statements.iter().enumerate() {
        if let Some(ref sid) = stmt.sid
            && !sid.is_empty()
            && !seen_sids.insert(sid.as_str())
        {
            issues.push(LintIssue {
                severity: LintSeverity::Warning,
                code: "duplicate_sid".into(),
                message: format!("Duplicate statement Sid '{sid}'"),
                statement_index: Some(idx),
            });
        }
        if stmt.effect == Effect::Allow {
            if stmt.negated_actions || stmt.negated_resources {
                issues.push(LintIssue {
                    severity: LintSeverity::Warning,
                    code: "allow_with_negation".into(),
                    message: "Allow statement uses NotAction or NotResource".into(),
                    statement_index: Some(idx),
                });
            }
            let star_action = stmt
                .actions
                .iter()
                .any(|a| matches!(a, CompiledActionPattern::Any));
            let star_res = stmt.resources.iter().any(|r| r.raw == "*");
            if star_action && star_res && stmt.conditions.is_empty() {
                issues.push(LintIssue {
                    severity: LintSeverity::Warning,
                    code: "wildcard_admin_allow".into(),
                    message: "Unconditional Allow with Action '*' and Resource '*'".into(),
                    statement_index: Some(idx),
                });
            }
            if matches!(stmt.principal, Some(PrincipalMatcher::AnyAuthenticated))
                && stmt.conditions.is_empty()
            {
                issues.push(LintIssue {
                    severity: LintSeverity::Warning,
                    code: "unconditional_wildcard_principal".into(),
                    message:
                        "Resource/Trust policy grants Allow to Principal '*' with no Condition"
                            .into(),
                    statement_index: Some(idx),
                });
            }
        }
    }

    LintReport {
        valid: true,
        issues,
    }
}
