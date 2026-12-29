//! Error taxonomy for the generic reconcile engine.

use crate::engine::types::{Digest, PhysicalId, PhysicalName, ResourceAddr, ResourceKind};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Blocking validation/safety error discovered during planning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "code", rename_all = "camelCase")]
pub enum PlanError {
    AdoptionRequiresRetainedBucket {
        addr: ResourceAddr,
    },
    ImmutableChange {
        addr: ResourceAddr,
        fields: Vec<String>,
    },
    NotOwned {
        addr: ResourceAddr,
        physical: PhysicalName,
        existing_id: PhysicalId,
    },
    DataDependentDetach {
        addr: ResourceAddr,
        dependent: ResourceAddr,
    },
    RetainedDependentDetach {
        addr: ResourceAddr,
        dependent: ResourceAddr,
    },
    PhysicalConflict {
        addr: ResourceAddr,
        other: ResourceAddr,
    },
    BranchMemberUnsupported {
        addr: ResourceAddr,
        kind: ResourceKind,
    },
    BranchEventSourceUnsupported {
        addr: ResourceAddr,
        source: ResourceAddr,
    },
    BranchSkippedReference {
        addr: ResourceAddr,
        target: ResourceAddr,
    },
    BranchPolicyActionUnsupported {
        addr: ResourceAddr,
        target: ResourceAddr,
        action: String,
    },
    BranchPolicyTargetAmbiguous {
        addr: ResourceAddr,
        resource: String,
        action: String,
    },
    BranchPolicyUnrepresentable {
        addr: ResourceAddr,
        resource: String,
        action: String,
        reason: String,
    },
}

impl PlanError {
    pub fn addr(&self) -> &ResourceAddr {
        match self {
            Self::AdoptionRequiresRetainedBucket { addr }
            | Self::ImmutableChange { addr, .. }
            | Self::NotOwned { addr, .. }
            | Self::DataDependentDetach { addr, .. }
            | Self::RetainedDependentDetach { addr, .. }
            | Self::PhysicalConflict { addr, .. }
            | Self::BranchMemberUnsupported { addr, .. }
            | Self::BranchEventSourceUnsupported { addr, .. }
            | Self::BranchSkippedReference { addr, .. }
            | Self::BranchPolicyActionUnsupported { addr, .. }
            | Self::BranchPolicyTargetAmbiguous { addr, .. }
            | Self::BranchPolicyUnrepresentable { addr, .. } => addr,
        }
    }

    /// Stable PascalCase reason matching this typed plan error variant.
    pub fn reason(&self) -> &'static str {
        match self {
            Self::AdoptionRequiresRetainedBucket { .. } => "AdoptionRequiresRetainedBucket",
            Self::ImmutableChange { .. } => "ImmutableChange",
            Self::NotOwned { .. } => "NotOwned",
            Self::DataDependentDetach { .. } => "DataDependentDetach",
            Self::RetainedDependentDetach { .. } => "RetainedDependentDetach",
            Self::PhysicalConflict { .. } => "PhysicalConflict",
            Self::BranchMemberUnsupported { .. } => "BranchMemberUnsupported",
            Self::BranchEventSourceUnsupported { .. } => "BranchEventSourceUnsupported",
            Self::BranchSkippedReference { .. } => "BranchSkippedReference",
            Self::BranchPolicyActionUnsupported { .. } => "BranchPolicyActionUnsupported",
            Self::BranchPolicyTargetAmbiguous { .. } => "BranchPolicyTargetAmbiguous",
            Self::BranchPolicyUnrepresentable { .. } => "BranchPolicyUnrepresentable",
        }
    }

    /// Deterministically orders and deduplicates plan errors, formatting tied diagnostics once.
    pub(crate) fn sort_and_dedup(errors: &mut Vec<Self>) {
        errors.sort_by(|a, b| a.addr().cmp(b.addr()));
        for tie in errors.chunk_by_mut(|a, b| a.addr() == b.addr()) {
            tie.sort_by_cached_key(ToString::to_string);
        }
        errors.dedup();
    }
}

impl fmt::Display for PlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AdoptionRequiresRetainedBucket { addr } => write!(
                f,
                "cannot adopt `{addr}`: only S3 buckets with deletionPolicy = retain may be adopted"
            ),
            Self::ImmutableChange { addr, fields } => {
                write!(
                    f,
                    "immutable field change on data resource `{addr}`: {}. Please rename the resource or delete it explicitly",
                    fields.join(", ")
                )
            }
            Self::NotOwned {
                addr,
                physical,
                existing_id,
            } => write!(
                f,
                "resource `{addr}` (physical `{physical}`, id `{existing_id}`) exists live but is not owned by this stack; set adopt = true to adopt"
            ),
            Self::DataDependentDetach { addr, dependent } => write!(
                f,
                "cannot detach stateful data dependent `{dependent}` to replace `{addr}` via DeleteBeforeCreate"
            ),
            Self::RetainedDependentDetach { addr, dependent } => write!(
                f,
                "cannot detach retained dependent `{dependent}` to replace `{addr}`"
            ),
            Self::PhysicalConflict { addr, other } => write!(
                f,
                "physical ownership collision between `{addr}` and `{other}`"
            ),
            Self::BranchMemberUnsupported { addr, kind } => write!(
                f,
                "branch member `{addr}` of kind `{kind}` is not supported for stack branching"
            ),
            Self::BranchEventSourceUnsupported { addr, source } => write!(
                f,
                "trigger `{addr}` cannot attach to stack-branch member `{source}`; set onBranch = \"skip\" or target a branch-local resource"
            ),
            Self::BranchSkippedReference { addr, target } => write!(
                f,
                "resource `{addr}` references `{target}`, which is skipped on branch targets"
            ),
            Self::BranchPolicyActionUnsupported {
                addr,
                target,
                action,
            } => write!(
                f,
                "branch policy `{addr}` grants unsupported action `{action}` on stack-branch member `{target}`"
            ),
            Self::BranchPolicyTargetAmbiguous {
                addr,
                resource,
                action,
            } => write!(
                f,
                "branch policy `{addr}` grant for action `{action}` on `{resource}` cannot be bound to a single stack-branch member"
            ),
            Self::BranchPolicyUnrepresentable {
                addr,
                resource,
                action,
                reason,
            } => write!(
                f,
                "branch policy `{addr}` cannot isolate action `{action}` on `{resource}`: {reason}"
            ),
        }
    }
}

/// Graph construction validation errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GraphError {
    DuplicateNode(ResourceAddr),
    DanglingDep {
        from: ResourceAddr,
        missing: ResourceAddr,
    },
    Cycle(Vec<ResourceAddr>),
}

impl fmt::Display for GraphError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicateNode(addr) => write!(f, "duplicate resource address `{addr}`"),
            Self::DanglingDep { from, missing } => {
                write!(
                    f,
                    "resource `{from}` depends on missing resource `{missing}`"
                )
            }
            Self::Cycle(nodes) => {
                let path: Vec<String> = nodes.iter().map(ToString::to_string).collect();
                write!(f, "dependency cycle detected: {}", path.join(" -> "))
            }
        }
    }
}

impl std::error::Error for GraphError {}

/// Errors returned by resource [`crate::engine::Driver`] implementations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DriverError {
    Failed { message: String, retryable: bool },
    NotFound(String),
    NotEmpty,
    Conflict,
    AccessDenied { action: String, arn: String },
}

impl DriverError {
    pub fn failed(message: impl Into<String>) -> Self {
        Self::Failed {
            message: message.into(),
            retryable: false,
        }
    }

    pub fn retryable(message: impl Into<String>) -> Self {
        Self::Failed {
            message: message.into(),
            retryable: true,
        }
    }
}

impl fmt::Display for DriverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Failed { message, .. } => f.write_str(message),
            Self::NotEmpty => f.write_str("bucket is not empty"),
            Self::Conflict => f.write_str("resource conflict, re-plan before applying"),
            Self::AccessDenied { action, arn } => write!(f, "AccessDenied for {action} on {arn}"),
            Self::NotFound(msg) => write!(f, "not found: {msg}"),
        }
    }
}

impl std::error::Error for DriverError {}

/// The registry wire discriminant is the engine error code.
pub type StateError = contracts::stack_rpc::StackError<ResourceAddr, PhysicalId>;

/// Top-level reconcile engine errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineError {
    Graph(GraphError),
    MissingDriver(ResourceKind),
    ApplyRequired(ResourceAddr),
    Driver {
        addr: ResourceAddr,
        source: DriverError,
    },
    StackBusy {
        holder: String,
        expires_at_ms: u64,
    },
    State(StateError),
    PlanStale {
        expected: Digest,
        actual: Digest,
    },
    PlanErrors(Vec<PlanError>),
    Serialization(String),
}

impl From<GraphError> for EngineError {
    fn from(err: GraphError) -> Self {
        Self::Graph(err)
    }
}

impl From<StateError> for EngineError {
    fn from(err: StateError) -> Self {
        match err {
            StateError::StackBusy {
                holder,
                expires_at_ms,
            } => Self::StackBusy {
                holder,
                expires_at_ms,
            },
            other => Self::State(other),
        }
    }
}

impl fmt::Display for EngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Graph(e) => write!(f, "graph error: {e}"),
            Self::ApplyRequired(addr) => write!(
                f,
                "apply required to recover creation of {addr} under lease"
            ),
            Self::MissingDriver(kind) => write!(f, "no driver registered for kind `{kind}`"),
            Self::Driver { addr, source } => write!(f, "driver error for `{addr}`: {source}"),
            Self::StackBusy {
                holder,
                expires_at_ms,
            } => write!(
                f,
                "stack busy: lease held by `{holder}` until {expires_at_ms}ms"
            ),
            Self::State(e) => write!(f, "state error: {e}"),
            Self::PlanStale { expected, actual } => write!(
                f,
                "plan is stale: expected digest `{expected}`, actual `{actual}`"
            ),
            Self::PlanErrors(errs) => {
                let msgs: Vec<String> = errs.iter().map(ToString::to_string).collect();
                write!(
                    f,
                    "plan contains {} error(s): {}",
                    errs.len(),
                    msgs.join("; ")
                )
            }
            Self::Serialization(msg) => write!(f, "serialization error: {msg}"),
        }
    }
}

impl std::error::Error for EngineError {}
