use crate::engine::{ResourceKind, ResourceKind as K};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::fmt;

/// Maximum length of a branch target name (`[a-z0-9-]{1,20}`, no leading/trailing `-`, no `--`).
const MAX_BRANCH_NAME_LEN: usize = 20;

/// Error returned when parsing a [`BranchName`] or [`Target`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetError(pub String);

impl fmt::Display for TargetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for TargetError {}

/// Validated branch target name matching `[a-z0-9-]{1,20}` with no leading/trailing `-`,
/// no `--`, and excluding `"main"`.
#[derive(
    Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(transparent)]
pub struct BranchName(String);

impl BranchName {
    pub fn parse(raw: &str) -> Result<Self, TargetError> {
        if raw.is_empty() || raw.len() > MAX_BRANCH_NAME_LEN {
            return Err(TargetError(format!(
                "branch name must be 1..={MAX_BRANCH_NAME_LEN} characters matching [a-z0-9-] with no leading/trailing '-' or '--'"
            )));
        }
        if raw == "main" {
            return Err(TargetError("branch name cannot be 'main'".into()));
        }
        if raw.starts_with('-') || raw.ends_with('-') {
            return Err(TargetError(
                "branch name cannot start or end with '-'".into(),
            ));
        }
        if raw.contains("--") {
            return Err(TargetError("branch name cannot contain '--'".into()));
        }
        if !raw
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(TargetError("branch name must match [a-z0-9-]{1,20}".into()));
        }
        Ok(Self(raw.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Registry target coordinate (`"branch/<name>"`).
    pub fn registry_target(&self) -> String {
        format!("branch/{}", self.0)
    }
}

impl AsRef<str> for BranchName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for BranchName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Deployment target: either `main` or `branch/<name>`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Target {
    Main,
    Branch(BranchName),
}

impl Target {
    pub fn parse(raw: &str) -> Result<Self, TargetError> {
        if raw == "main" {
            return Ok(Self::Main);
        }
        if let Some(name) = raw.strip_prefix("branch/") {
            return Ok(Self::Branch(BranchName::parse(name)?));
        }
        Err(TargetError(format!(
            "unsupported target '{raw}': expected 'main' or 'branch/<name>'"
        )))
    }

    pub(crate) fn as_registry_target(&self) -> String {
        match self {
            Self::Main => "main".to_owned(),
            Self::Branch(branch) => branch.registry_target(),
        }
    }

    pub fn branch(&self) -> Option<&BranchName> {
        match self {
            Self::Main => None,
            Self::Branch(branch) => Some(branch),
        }
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Main => f.write_str("main"),
            Self::Branch(branch) => write!(f, "branch/{branch}"),
        }
    }
}

/// Canonical stack-branch name stored in `StackBranchPort` for a `(stack, branch)` pair.
pub fn stack_branch_name(stack: &str, branch: &BranchName) -> String {
    format!("{stack}--{branch}")
}

/// Parses a canonical stack-branch name (`{stack}--{branch}`) back into `(stack, branch)`.
///
/// Because [`BranchName`] rejects `--` and leading/trailing `-`, splitting on the final `--`
/// has a single unambiguous answer even when `stack` itself contains `-` or `--`.
pub fn parse_stack_branch_name(raw: &str) -> Result<(&str, BranchName), TargetError> {
    let Some((stack, raw_branch)) = raw.rsplit_once("--") else {
        return Err(TargetError(format!(
            "invalid stack branch name '{raw}': expected '<stack>--<branch>'"
        )));
    };
    if contracts::validation::validate_segment_id(stack).is_err() {
        return Err(TargetError(format!(
            "invalid stack name '{stack}' in stack branch name '{raw}'"
        )));
    }
    Ok((stack, BranchName::parse(raw_branch)?))
}

/// Canonical branch-local physical name for a resource not backed by a CoW stack-branch member.
///
/// FIFO SQS queues must retain their `.fifo` suffix, so `--{branch}` is inserted before `.fifo`.
pub fn branch_physical_name(
    kind: ResourceKind,
    base: &str,
    branch: &BranchName,
    fifo: bool,
) -> String {
    if kind == K::Queue
        && fifo
        && let Some(stem) = base.strip_suffix(".fifo")
    {
        return format!("{stem}--{branch}.fifo");
    }
    format!("{base}--{branch}")
}
