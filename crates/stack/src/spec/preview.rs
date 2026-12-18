//! Declarative specification for `GamjaPreview` (`stack.gamja.io/v1alpha1`).

use super::{
    SpecError, SpecErrorKind, StackSpec, ValidatedStack, validate, validate_for_branch,
    validate_logical_name,
};
use crate::target::{BranchName, stack_branch_name};
use contracts::{branch_stack::MAX_STACK_NAME_LEN, validation::validate_segment_id};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::{fmt, time::Duration};

/// Default preview TTL (`168h` = 7 days).
pub const DEFAULT_PREVIEW_TTL_SECS: u64 = 168 * 3600;
/// Maximum allowed preview TTL (`720h` = 30 days).
pub const MAX_PREVIEW_TTL_SECS: u64 = 720 * 3600;
pub const DEFAULT_PREVIEW_TTL: Duration = Duration::from_secs(DEFAULT_PREVIEW_TTL_SECS);
pub const MAX_PREVIEW_TTL: Duration = Duration::from_secs(MAX_PREVIEW_TTL_SECS);

/// Positive Go-style duration string (units `s`, `m`, `h`, `d`), bounded to `1s..=720h`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(try_from = "String", into = "String")]
pub struct PreviewDuration(String);

impl PreviewDuration {
    pub fn parse(raw: &str) -> Result<Self, String> {
        parse_duration_secs(raw)?;
        Ok(Self(raw.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn as_duration(&self) -> Duration {
        Duration::from_secs(parse_duration_secs(&self.0).unwrap_or(DEFAULT_PREVIEW_TTL_SECS))
    }
}

impl TryFrom<String> for PreviewDuration {
    type Error = String;

    fn try_from(raw: String) -> Result<Self, Self::Error> {
        Self::parse(&raw)
    }
}

impl From<PreviewDuration> for String {
    fn from(value: PreviewDuration) -> Self {
        value.0
    }
}

impl fmt::Display for PreviewDuration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn parse_duration_secs(raw: &str) -> Result<u64, String> {
    if raw.is_empty() {
        return Err("preview ttl must not be empty".into());
    }
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    let mut total: u64 = 0;
    while i < bytes.len() {
        let start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == start || i >= bytes.len() {
            return Err(format!(
                "invalid preview ttl '{raw}': expected positive duration like '168h' or '30m'"
            ));
        }
        let amount: u64 = raw[start..i]
            .parse()
            .map_err(|_| format!("invalid preview ttl '{raw}': duration overflow"))?;
        let multiplier: u64 = match bytes[i] {
            b's' => 1,
            b'm' => 60,
            b'h' => 3600,
            b'd' => 86_400,
            _ => {
                return Err(format!(
                    "invalid preview ttl '{raw}': supported units are s, m, h, d"
                ));
            }
        };
        i += 1;
        let part = amount
            .checked_mul(multiplier)
            .ok_or_else(|| format!("invalid preview ttl '{raw}': duration overflow"))?;
        total = total
            .checked_add(part)
            .ok_or_else(|| format!("invalid preview ttl '{raw}': duration overflow"))?;
    }
    if total == 0 {
        return Err("preview ttl must be greater than zero".into());
    }
    if total > MAX_PREVIEW_TTL_SECS {
        return Err(format!(
            "preview ttl '{raw}' exceeds maximum of 720h ({MAX_PREVIEW_TTL_SECS}s)"
        ));
    }
    Ok(total)
}

/// Wire form of `GamjaPreview.spec` (`stack.gamja.io/v1alpha1`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PreviewSpec {
    /// The PR's version of `gamja.toml`, produced by `gamja stack export --format k8s --kind preview`.
    pub stack: StackSpec,
    /// The gamja stack whose `main` deployment is the parent; defaults to `stack.name`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base: Option<String>,
    /// Target branch name; defaults to `metadata.name`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub branch: Option<BranchName>,
    /// Kubernetes ServiceAccount of the preview's app pods.
    pub app_service_account: String,
    /// Preview TTL; defaults to `168h`, maximum `720h`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl: Option<PreviewDuration>,
}

impl PreviewSpec {
    pub fn effective_base(&self) -> &str {
        self.base.as_deref().unwrap_or(&self.stack.name)
    }

    pub fn effective_ttl(&self) -> Duration {
        self.ttl
            .as_ref()
            .map_or(DEFAULT_PREVIEW_TTL, PreviewDuration::as_duration)
    }
}

/// Validated `GamjaPreview` specification with resolved defaults.
#[derive(Clone, Debug, PartialEq)]
pub struct ValidatedPreview {
    pub stack: ValidatedStack,
    pub base: String,
    pub branch: BranchName,
    pub app_service_account: String,
    pub ttl: Duration,
}

fn is_valid_k8s_subdomain(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// Validate a [`PreviewSpec`] against all S13 invariants and branch limits.
pub fn validate_preview(
    spec: &PreviewSpec,
    default_branch: &str,
) -> Result<ValidatedPreview, Vec<SpecError>> {
    let mut errors = Vec::new();

    if !is_valid_k8s_subdomain(&spec.app_service_account) {
        errors.push(SpecError::new(
            "/appServiceAccount",
            SpecErrorKind::InvalidName,
            "appServiceAccount must be a valid Kubernetes ServiceAccount name",
        ));
    }

    let base = spec.effective_base().to_owned();
    if validate_logical_name(&base).is_err() || validate_segment_id(&base).is_err() {
        errors.push(SpecError::new(
            "/base",
            SpecErrorKind::InvalidName,
            "base stack name is invalid",
        ));
    }

    let raw_branch = spec
        .branch
        .as_ref()
        .map(BranchName::as_str)
        .unwrap_or(default_branch);
    let parsed_branch = match BranchName::parse(raw_branch) {
        Ok(branch) => Some(branch),
        Err(err) => {
            errors.push(SpecError::new(
                "/branch",
                SpecErrorKind::InvalidName,
                err.to_string(),
            ));
            None
        }
    };

    let ttl = match &spec.ttl {
        Some(raw) => match parse_duration_secs(raw.as_str()) {
            Ok(secs) => Duration::from_secs(secs),
            Err(msg) => {
                errors.push(SpecError::new("/ttl", SpecErrorKind::InvalidName, msg));
                DEFAULT_PREVIEW_TTL
            }
        },
        None => DEFAULT_PREVIEW_TTL,
    };

    let validated_stack = match validate(&spec.stack) {
        Ok(valid) => Some(valid),
        Err(stack_errors) => {
            for mut err in stack_errors {
                err.path = format!("/stack{}", err.path);
                errors.push(err);
            }
            None
        }
    };

    if let (Some(valid_stack), Some(branch)) = (&validated_stack, &parsed_branch) {
        if let Err(branch_errors) = validate_for_branch(valid_stack, branch) {
            for mut err in branch_errors {
                err.path = format!("/stack{}", err.path);
                errors.push(err);
            }
        }
        let sb_name = stack_branch_name(&base, branch);
        if sb_name.len() > MAX_STACK_NAME_LEN {
            errors.push(SpecError::new(
                "/base",
                SpecErrorKind::InvalidName,
                format!(
                    "base stack branch name '{sb_name}' exceeds {MAX_STACK_NAME_LEN} characters"
                ),
            ));
        }
    }

    if !errors.is_empty() {
        return Err(errors);
    }

    Ok(ValidatedPreview {
        stack: validated_stack.unwrap_or_else(|| unreachable!("checked above")),
        base,
        branch: parsed_branch.unwrap_or_else(|| unreachable!("checked above")),
        app_service_account: spec.app_service_account.clone(),
        ttl,
    })
}
