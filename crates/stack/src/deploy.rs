//! Shared branch deployment orchestration (`deploy_branch`, `destroy_branch`, `plan_branch`,
//! `drift_branch`) called by both the CLI and operator.

use crate::{
    engine::{
        ApplyReport, ChangeAction, DeletionPolicy, DeploymentRecord, Digest, DriftReport,
        EngineError, FailedChange, PLAN_FORMAT_V1, PhysicalName, Plan, ResourceAddr, ResourceGraph,
        StackTarget, StateError, canonical_json_digest,
    },
    lower::{TargetResolver, lower},
    outputs::Outputs,
    spec::{self, ResolvedStackSpec, SpecError, ValidatedStack},
    target::{
        BranchName, BranchTarget, ResolverOptions, collect_branch_members, member_selector_hint,
        stack_branch_name,
    },
};
use async_trait::async_trait;
use contracts::{
    branch::AsOfPoint,
    branch_stack::{
        CreateStackReq, MemberService, MemberSpec, StackBranchError, StackRef, StackState,
    },
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

/// Transport-agnostic client port required by [`deploy_branch`], [`destroy_branch`],
/// [`plan_branch`], and [`drift_branch`].
#[async_trait]
pub trait BranchDeployClient: Send + Sync {
    fn endpoint(&self) -> &str;
    fn region(&self) -> &str;

    async fn load_deployment(&self, target: &StackTarget) -> Result<DeploymentRecord, StateError>;

    async fn get_stack_branch(&self, name: &str) -> Result<Option<StackRef>, StackBranchError>;

    async fn create_stack_branch(&self, req: CreateStackReq) -> Result<StackRef, StackBranchError>;

    async fn delete_stack_branch(&self, name: &str) -> Result<(), StackBranchError>;

    async fn plan_target(
        &self,
        target: &StackTarget,
        graph: &ResourceGraph,
        manager: &str,
        destroy: bool,
    ) -> Result<Plan, EngineError>;

    async fn apply_target(
        &self,
        target: &StackTarget,
        graph: &ResourceGraph,
        spec: Option<&ValidatedStack>,
        manager: &str,
        destroy: bool,
    ) -> Result<ApplyReport, EngineError>;

    async fn delete_deployment(&self, target: &StackTarget) -> Result<(), StateError>;
}

/// Typed error domain for shared branch deploy / destroy / plan operations.
#[derive(Debug, Clone, PartialEq)]
pub enum DeployError {
    Validation(Vec<SpecError>),
    MainDeploymentMissing {
        account: String,
        stack: String,
    },
    Branch(StackBranchError),
    Engine(EngineError),
    State(StateError),
    ApplyFailed(FailedChange),
    MainInventoryOverlap {
        addr: ResourceAddr,
        physical: PhysicalName,
    },
    BranchNotReady {
        name: String,
        state: StackState,
    },
    BranchMemberMismatch {
        name: String,
    },
}

impl From<StackBranchError> for DeployError {
    fn from(err: StackBranchError) -> Self {
        Self::Branch(err)
    }
}

impl From<EngineError> for DeployError {
    fn from(err: EngineError) -> Self {
        Self::Engine(err)
    }
}

impl From<StateError> for DeployError {
    fn from(err: StateError) -> Self {
        Self::State(err)
    }
}

impl fmt::Display for DeployError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Validation(errors) => {
                let msgs: Vec<String> = errors.iter().map(ToString::to_string).collect();
                write!(f, "invalid branch spec: {}", msgs.join("; "))
            }
            Self::MainDeploymentMissing { account, stack } => write!(
                f,
                "main deployment is required before deploying a branch of `{account}/{stack}`"
            ),
            Self::Branch(e) => write!(f, "stack branch error: {e}"),
            Self::Engine(e) => write!(f, "{e}"),
            Self::State(e) => write!(f, "stack state error: {e}"),
            Self::ApplyFailed(failed) => {
                write!(f, "mutation failed for `{}`: {}", failed.addr, failed.error)
            }
            Self::MainInventoryOverlap { addr, physical } => write!(
                f,
                "refusing branch mutation on `{addr}` (`{physical}`): overlaps with main inventory"
            ),
            Self::BranchNotReady { name, state } => write!(
                f,
                "stack branch `{name}` is in state `{state}`, expected Ready"
            ),
            Self::BranchMemberMismatch { name } => write!(
                f,
                "existing stack branch `{name}` members do not match main's data inventory"
            ),
        }
    }
}

impl std::error::Error for DeployError {}

/// Data-plane branch access hint for one CoW stack-branch member.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BranchAccessHint {
    pub addr: ResourceAddr,
    pub physical: String,
    pub service: MemberService,
    pub selector_hint: String,
    pub branch_id: String,
}

/// Outcome returned by [`deploy_branch`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BranchDeployReport {
    pub target: StackTarget,
    pub branch: BranchName,
    pub stack_branch: Option<StackRef>,
    pub apply: ApplyReport,
    pub outputs: BTreeMap<String, String>,
    pub hints: Vec<BranchAccessHint>,
}

/// Outcome returned by [`destroy_branch`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BranchDestroyReport {
    pub target: StackTarget,
    pub branch: BranchName,
    pub apply: Option<ApplyReport>,
    pub stack_branch_deleted: bool,
    pub deployment_deleted: bool,
}

fn validate_local(spec: &ValidatedStack, branch: &BranchName) -> Result<(), DeployError> {
    spec::validate_for_branch(spec, branch).map_err(DeployError::Validation)?;
    ResolvedStackSpec::try_from(spec.clone()).map_err(|e| DeployError::Validation(vec![e]))?;
    Ok(())
}

async fn load_required_main(
    client: &(impl BranchDeployClient + ?Sized),
    account: &str,
    stack: &str,
) -> Result<DeploymentRecord, DeployError> {
    let main_target = StackTarget::new(account, stack, "main");
    let main = client.load_deployment(&main_target).await?;
    if main.generation == 0 && main.inventory().is_empty() {
        return Err(DeployError::MainDeploymentMissing {
            account: account.to_owned(),
            stack: stack.to_owned(),
        });
    }
    Ok(main)
}

fn verify_stack_branch(existing: &StackRef, expected: &[MemberSpec]) -> Result<(), DeployError> {
    if existing.state != StackState::Ready {
        return Err(DeployError::BranchNotReady {
            name: existing.name.clone(),
            state: existing.state,
        });
    }
    let mut actual: Vec<MemberSpec> = existing
        .members
        .iter()
        .map(|m| MemberSpec::new(m.service, &m.resource))
        .collect();
    actual.sort();
    actual.dedup();
    if actual != expected {
        return Err(DeployError::BranchMemberMismatch {
            name: existing.name.clone(),
        });
    }
    Ok(())
}

async fn ensure_stack_branch(
    client: &(impl BranchDeployClient + ?Sized),
    name: &str,
    members: Vec<MemberSpec>,
) -> Result<StackRef, DeployError> {
    if let Some(existing) = client.get_stack_branch(name).await? {
        verify_stack_branch(&existing, &members)?;
        return Ok(existing);
    }
    let req = CreateStackReq {
        name: name.to_owned(),
        members: members.clone(),
        as_of: AsOfPoint::Latest,
    };
    match client.create_stack_branch(req).await {
        Ok(created) => {
            verify_stack_branch(&created, &members)?;
            Ok(created)
        }
        Err(StackBranchError::StackExists(_)) => {
            let existing = client
                .get_stack_branch(name)
                .await?
                .ok_or_else(|| StackBranchError::StackNotFound(name.to_owned()))?;
            verify_stack_branch(&existing, &members)?;
            Ok(existing)
        }
        Err(err) => Err(DeployError::Branch(err)),
    }
}

fn assert_no_main_graph_overlap(
    graph: &ResourceGraph,
    main: &DeploymentRecord,
) -> Result<(), DeployError> {
    let main_physicals: BTreeSet<(crate::engine::ResourceKind, &str)> = main
        .inventory()
        .iter()
        .map(|(addr, item)| (addr.kind, item.physical.as_str()))
        .collect();
    for node in graph.nodes().values() {
        if node.deletion != DeletionPolicy::Delete {
            return Err(DeployError::Engine(EngineError::Serialization(format!(
                "branch resource `{}` must enforce deletionPolicy = delete",
                node.addr
            ))));
        }
        if main_physicals.contains(&(node.addr.kind, node.physical.as_str())) {
            return Err(DeployError::MainInventoryOverlap {
                addr: node.addr.clone(),
                physical: node.physical.clone(),
            });
        }
    }
    Ok(())
}

fn assert_no_main_record_overlap(
    branch: &DeploymentRecord,
    main: &DeploymentRecord,
) -> Result<(), DeployError> {
    let main_physicals: BTreeSet<(crate::engine::ResourceKind, &str)> = main
        .inventory()
        .iter()
        .map(|(addr, item)| (addr.kind, item.physical.as_str()))
        .collect();
    let main_ids: BTreeSet<(crate::engine::ResourceKind, &str)> = main
        .inventory()
        .iter()
        .map(|(addr, item)| (addr.kind, item.id.as_str()))
        .collect();
    for (addr, item) in branch
        .inventory()
        .iter()
        .chain(branch.retiring().values().map(|r| (&r.addr, &r.old)))
    {
        if main_physicals.contains(&(addr.kind, item.physical.as_str()))
            || main_ids.contains(&(addr.kind, item.id.as_str()))
        {
            return Err(DeployError::MainInventoryOverlap {
                addr: addr.clone(),
                physical: item.physical.clone(),
            });
        }
    }
    for pending in branch.pending().values() {
        if main_physicals.contains(&(pending.addr.kind, pending.physical.as_str())) {
            return Err(DeployError::MainInventoryOverlap {
                addr: pending.addr.clone(),
                physical: pending.physical.clone(),
            });
        }
    }
    Ok(())
}

/// Computes a read-only plan for a branch target without creating or mutating any stack branch.
pub async fn plan_branch(
    client: &(impl BranchDeployClient + ?Sized),
    spec: &ValidatedStack,
    branch: &BranchName,
    manager: &str,
    resolver_opts: &ResolverOptions,
) -> Result<Plan, DeployError> {
    validate_local(spec, branch)?;
    let account = spec.as_spec().account.as_deref().unwrap_or("root");
    let stack_name = &spec.as_spec().name;
    let main = load_required_main(client, account, stack_name).await?;
    let sb_name = stack_branch_name(stack_name, branch);
    let existing_branch = client.get_stack_branch(&sb_name).await?;
    let resolver = BranchTarget::resolve_with_options(
        spec,
        &main,
        branch,
        client.region(),
        account,
        existing_branch.as_ref(),
        resolver_opts,
    );
    let branch_target = StackTarget::new(account, stack_name, branch.registry_target());
    match lower(spec, &resolver) {
        Ok(graph) => {
            assert_no_main_graph_overlap(&graph, &main)?;
            Ok(client
                .plan_target(&branch_target, &graph, manager, false)
                .await?)
        }
        Err(EngineError::PlanErrors(errors)) => {
            let record = client.load_deployment(&branch_target).await?;
            let spec_digest = Digest(spec::digest(spec).to_string());
            let plan_digest =
                canonical_json_digest(&(&spec_digest, &errors)).map_err(DeployError::Engine)?;
            Ok(Plan {
                format: PLAN_FORMAT_V1.to_owned(),
                base_generation: record.generation,
                spec_digest,
                plan_digest,
                changes: Vec::new(),
                errors,
                detach: Vec::new(),
                retire: Vec::new(),
                recovery_entries: 0,
            })
        }
        Err(err) => Err(DeployError::Engine(err)),
    }
}

/// Computes read-only drift for a branch target.
pub async fn drift_branch(
    client: &(impl BranchDeployClient + ?Sized),
    spec: &ValidatedStack,
    branch: &BranchName,
    manager: &str,
    resolver_opts: &ResolverOptions,
) -> Result<DriftReport, DeployError> {
    let plan = plan_branch(client, spec, branch, manager, resolver_opts).await?;
    let drifted = plan
        .changes
        .iter()
        .filter(|c| c.action != ChangeAction::NoOp)
        .cloned()
        .collect();
    let has_drift = plan.has_changes() || plan.has_errors();
    Ok(DriftReport {
        plan,
        drifted,
        has_drift,
    })
}

/// Deploys `spec` onto `branch/<name>` backed by a CoW stack branch of `main`'s data inventory.
///
/// Validates branch name limits and collisions before issuing any remote call, requires an
/// existing `main` deployment, ensures the CoW stack branch idempotently, lowers through the
/// single [`BranchTarget`] resolver, applies through the shared reconcile engine, and returns
/// outputs plus branch access hints.
pub async fn deploy_branch(
    client: &(impl BranchDeployClient + ?Sized),
    spec: &ValidatedStack,
    branch: &BranchName,
    manager: &str,
    resolver_opts: &ResolverOptions,
) -> Result<BranchDeployReport, DeployError> {
    // Validate locally before any remote call.
    validate_local(spec, branch)?;
    let account = spec.as_spec().account.as_deref().unwrap_or("root");
    let stack_name = &spec.as_spec().name;

    // 1. Require a main deployment.
    let main = load_required_main(client, account, stack_name).await?;

    // Pre-check branch resolution rules (1, 4, 5) before creating any stack branch.
    let preview = BranchTarget::resolve_with_options(
        spec,
        &main,
        branch,
        client.region(),
        account,
        None,
        resolver_opts,
    );
    let _ = lower(spec, &preview)?;

    // 2. Ensure the CoW stack branch over main's supported data members (create-if-absent).
    let members = collect_branch_members(spec, &main).map_err(EngineError::PlanErrors)?;
    let sb_name = stack_branch_name(stack_name, branch);
    let stack_branch = if members.is_empty() {
        None
    } else {
        Some(ensure_stack_branch(client, &sb_name, members).await?)
    };

    // 3. Resolve through the single TargetResolver and apply to `branch/<name>`.
    let resolver = BranchTarget::resolve_with_options(
        spec,
        &main,
        branch,
        client.region(),
        account,
        stack_branch.as_ref(),
        resolver_opts,
    );
    let graph = lower(spec, &resolver)?;
    assert_no_main_graph_overlap(&graph, &main)?;

    let branch_target = StackTarget::new(account, stack_name, branch.registry_target());
    let apply = client
        .apply_target(&branch_target, &graph, Some(spec), manager, false)
        .await?;
    if let Some(failed) = apply.failed {
        return Err(DeployError::ApplyFailed(failed));
    }

    // 4. Compute shared outputs and access hints.
    let outputs = Outputs::for_target(spec, &graph, &resolver, client.endpoint(), client.region());
    let hints = resolver
        .branch_members()
        .iter()
        .filter_map(|member| {
            let branch_id = member.branch_id.clone()?;
            Some(BranchAccessHint {
                addr: member.addr.clone(),
                physical: member.physical.clone(),
                service: member.service,
                selector_hint: member_selector_hint(member.service).to_owned(),
                branch_id,
            })
        })
        .collect();

    Ok(BranchDeployReport {
        target: branch_target,
        branch: branch.clone(),
        stack_branch,
        apply,
        outputs,
        hints,
    })
}

/// Idempotently destroys a branch target: deletes all branch-local resources, deletes the CoW
/// stack branch, and removes the branch deployment record. Never touches any resource in
/// `main`'s inventory.
pub async fn destroy_branch(
    client: &(impl BranchDeployClient + ?Sized),
    account: &str,
    stack: &str,
    branch: &BranchName,
    manager: &str,
) -> Result<BranchDestroyReport, DeployError> {
    let main_target = StackTarget::new(account, stack, "main");
    let branch_target = StackTarget::new(account, stack, branch.registry_target());

    let main_record = client.load_deployment(&main_target).await?;
    let branch_record = client.load_deployment(&branch_target).await?;

    // Fail closed if the branch record ever references a physical name or ID owned by main.
    assert_no_main_record_overlap(&branch_record, &main_record)?;

    // 1. Delete every branch-local resource via the shared reconcile engine.
    let has_resources = !branch_record.inventory().is_empty()
        || !branch_record.pending().is_empty()
        || !branch_record.retiring().is_empty();
    let apply = if has_resources {
        let empty = ResourceGraph::new(vec![]).map_err(EngineError::from)?;
        let report = client
            .apply_target(&branch_target, &empty, None, manager, true)
            .await?;
        if let Some(failed) = report.failed {
            return Err(DeployError::ApplyFailed(failed));
        }
        Some(report)
    } else {
        None
    };

    // 2. Delete the CoW stack branch (idempotent on StackNotFound).
    let sb_name = stack_branch_name(stack, branch);
    let stack_branch_deleted = match client.delete_stack_branch(&sb_name).await {
        Ok(()) => true,
        Err(StackBranchError::StackNotFound(_)) => false,
        Err(err) => return Err(DeployError::Branch(err)),
    };

    // 3. Delete the branch deployment record (idempotent when already absent).
    let deployment_deleted = branch_record.generation > 0 || apply.is_some();
    client.delete_deployment(&branch_target).await?;

    Ok(BranchDestroyReport {
        target: branch_target,
        branch: branch.clone(),
        apply,
        stack_branch_deleted,
        deployment_deleted,
    })
}
