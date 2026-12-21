//! Shared branch deployment orchestration (`deploy_branch`, `destroy_branch`, `plan_branch`,
//! `drift_branch`) called by both the CLI and operator.

use crate::{
    engine::{
        ApplyReport, DeletionPolicy, DeploymentRecord, Digest, DriftReport, EngineError,
        FailedChange, JournalEntry, Lease, PLAN_FORMAT_V1, PhysicalName, Plan, ResourceAddr,
        ResourceGraph, StackBranchBinding, StackTarget, StateError,
        apply::{BranchApplyContext, OwnedBranchTransition},
        canonical_json_digest,
        plan::BranchPlanContext,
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
        generate_creation_token,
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

    async fn acquire_deployment_lease(
        &self,
        target: &StackTarget,
        manager: &str,
        destroy: bool,
    ) -> Result<Lease, StateError>;

    async fn release_deployment_lease(
        &self,
        target: &StackTarget,
        lease: &Lease,
    ) -> Result<(), StateError>;

    async fn journal_deployment(
        &self,
        target: &StackTarget,
        lease: &Lease,
        entry: JournalEntry,
    ) -> Result<(), StateError>;

    async fn get_stack_branch(&self, name: &str) -> Result<Option<StackRef>, StackBranchError>;

    async fn create_stack_branch(&self, req: CreateStackReq) -> Result<StackRef, StackBranchError>;

    async fn delete_stack_branch(
        &self,
        name: &str,
        expected_stack_id: &str,
    ) -> Result<(), StackBranchError>;

    fn expected_plan_digest(&self) -> Option<&Digest> {
        None
    }

    async fn plan_target(
        &self,
        target: &StackTarget,
        graph: &ResourceGraph,
        manager: &str,
        destroy: bool,
    ) -> Result<Plan, EngineError>;

    async fn plan_target_with_branch(
        &self,
        target: &StackTarget,
        graph: &ResourceGraph,
        manager: &str,
        destroy: bool,
        _branch: Option<&BranchPlanContext>,
    ) -> Result<Plan, EngineError> {
        self.plan_target(target, graph, manager, destroy).await
    }

    async fn apply_target(
        &self,
        target: &StackTarget,
        graph: &ResourceGraph,
        spec: Option<&ValidatedStack>,
        manager: &str,
        destroy: bool,
    ) -> Result<ApplyReport, EngineError>;

    async fn apply_target_with_branch(
        &self,
        target: &StackTarget,
        graph: &ResourceGraph,
        spec: Option<&ValidatedStack>,
        manager: &str,
        destroy: bool,
        _branch: Option<&BranchApplyContext>,
    ) -> Result<ApplyReport, EngineError> {
        self.apply_target(target, graph, spec, manager, destroy)
            .await
    }

    async fn delete_deployment(&self, target: &StackTarget) -> Result<(), StateError>;
}

/// Specific reason stack-branch ownership could not be verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StackBranchOwnershipError {
    /// A live stack branch exists, but no branch deployment record exists for this target.
    MissingDeploymentRecord { live_stack_id: String },
    /// A live stack branch exists, but the branch deployment record has no recorded `stack_id`.
    MissingRecordedStackId { live_stack_id: String },
    /// A live stack branch exists, while the deployment record only has an unconfirmed create intent.
    UnconfirmedCreateIntent { live_stack_id: String },
    /// The recorded `stack_id` does not match the live stack branch's `stack_id`.
    StackIdMismatch {
        recorded_stack_id: String,
        live_stack_id: String,
    },
    /// The recorded stack-branch name does not match the expected canonical name.
    BranchNameMismatch {
        recorded_name: String,
        expected_name: String,
    },
    /// The branch deployment record owns a `stack_id`, but the live stack branch is missing.
    LiveBranchMissing { recorded_stack_id: String },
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
    StackBranchOwnership {
        name: String,
        reason: StackBranchOwnershipError,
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
            Self::StackBranchOwnership { name, reason } => match reason {
                StackBranchOwnershipError::MissingDeploymentRecord { live_stack_id } => write!(
                    f,
                    "refusing operation on stack branch `{name}` (live stack_id `{live_stack_id}`): branch deployment record is missing"
                ),
                StackBranchOwnershipError::MissingRecordedStackId { live_stack_id } => write!(
                    f,
                    "refusing operation on stack branch `{name}` (live stack_id `{live_stack_id}`): deployment record is missing recorded stack_id"
                ),
                StackBranchOwnershipError::UnconfirmedCreateIntent { live_stack_id } => write!(
                    f,
                    "refusing operation on stack branch `{name}` (live stack_id `{live_stack_id}`): deployment record has only an unconfirmed create intent and no recorded stack_id"
                ),
                StackBranchOwnershipError::StackIdMismatch {
                    recorded_stack_id,
                    live_stack_id,
                } => write!(
                    f,
                    "refusing operation on stack branch `{name}`: recorded stack_id `{recorded_stack_id}` does not match live stack_id `{live_stack_id}`"
                ),
                StackBranchOwnershipError::BranchNameMismatch {
                    recorded_name,
                    expected_name,
                } => write!(
                    f,
                    "refusing operation on stack branch `{expected_name}`: deployment record binds `{recorded_name}`"
                ),
                StackBranchOwnershipError::LiveBranchMissing { recorded_stack_id } => write!(
                    f,
                    "stack branch `{name}` (recorded stack_id `{recorded_stack_id}`) is missing"
                ),
            },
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

fn has_deployment_record(record: &DeploymentRecord) -> bool {
    record.generation > 0
        || !record.inventory().is_empty()
        || !record.pending().is_empty()
        || !record.retiring().is_empty()
        || record.stack_branch().is_some()
}

fn ownership_error(name: &str, reason: StackBranchOwnershipError) -> DeployError {
    DeployError::StackBranchOwnership {
        name: name.to_owned(),
        reason,
    }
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum OwnershipMode {
    Plan,
    Destroy,
}

fn verify_branch_ownership(
    sb_name: &str,
    record: &DeploymentRecord,
    live: Option<&StackRef>,
    mode: OwnershipMode,
) -> Result<Option<String>, DeployError> {
    if let Some(binding) = record.stack_branch()
        && binding.name() != sb_name
    {
        return Err(ownership_error(
            sb_name,
            StackBranchOwnershipError::BranchNameMismatch {
                recorded_name: binding.name().to_owned(),
                expected_name: sb_name.to_owned(),
            },
        ));
    }
    match (record.stack_branch(), live) {
        (None, None) => Ok(None),
        (None, Some(existing)) => Err(ownership_error(
            sb_name,
            if has_deployment_record(record) {
                StackBranchOwnershipError::MissingRecordedStackId {
                    live_stack_id: existing.stack_id.clone(),
                }
            } else {
                StackBranchOwnershipError::MissingDeploymentRecord {
                    live_stack_id: existing.stack_id.clone(),
                }
            },
        )),
        (Some(StackBranchBinding::PendingCreate { .. }), Some(existing))
            if mode == OwnershipMode::Destroy =>
        {
            Err(ownership_error(
                sb_name,
                StackBranchOwnershipError::UnconfirmedCreateIntent {
                    live_stack_id: existing.stack_id.clone(),
                },
            ))
        }
        (Some(StackBranchBinding::PendingCreate { .. }), _) => Ok(None),
        (Some(StackBranchBinding::Owned { stack_id, .. }), None) if mode == OwnershipMode::Plan => {
            Err(ownership_error(
                sb_name,
                StackBranchOwnershipError::LiveBranchMissing {
                    recorded_stack_id: stack_id.clone(),
                },
            ))
        }
        (Some(StackBranchBinding::Owned { .. }), None) => Ok(None),
        (Some(StackBranchBinding::Owned { stack_id, .. }), Some(existing)) => {
            if existing.stack_id != *stack_id {
                return Err(ownership_error(
                    sb_name,
                    StackBranchOwnershipError::StackIdMismatch {
                        recorded_stack_id: stack_id.clone(),
                        live_stack_id: existing.stack_id.clone(),
                    },
                ));
            }
            Ok(Some(stack_id.clone()))
        }
    }
}

async fn create_and_record_stack_branch(
    client: &(impl BranchDeployClient + ?Sized),
    branch_target: &StackTarget,
    lease: &Lease,
    req: CreateStackReq,
    expected_members: &[MemberSpec],
) -> Result<StackRef, DeployError> {
    let sb_name = req.name.clone();
    match client.create_stack_branch(req).await {
        Ok(created) => {
            if created.name != sb_name {
                return Err(ownership_error(
                    &sb_name,
                    StackBranchOwnershipError::BranchNameMismatch {
                        recorded_name: created.name,
                        expected_name: sb_name.clone(),
                    },
                ));
            }
            if created.stack_id.is_empty() {
                return Err(DeployError::Branch(StackBranchError::Internal(
                    "create_stack_branch returned empty stack_id".into(),
                )));
            }
            client
                .journal_deployment(
                    branch_target,
                    lease,
                    JournalEntry::StackBranchOwned {
                        name: sb_name,
                        stack_id: created.stack_id.clone(),
                    },
                )
                .await?;
            verify_stack_branch(&created, expected_members)?;
            Ok(created)
        }
        Err(StackBranchError::StackExists(_)) => {
            // Retries replay the exact persisted create request (name, members, as_of,
            // creation_token), so StackExists proves the live branch was not created by this
            // intent; clear the unconfirmed intent and never adopt a live branch by name or members.
            let _ = client
                .journal_deployment(branch_target, lease, JournalEntry::StackBranchCleared)
                .await;
            if let Ok(Some(existing)) = client.get_stack_branch(&sb_name).await {
                return Err(ownership_error(
                    &sb_name,
                    StackBranchOwnershipError::MissingRecordedStackId {
                        live_stack_id: existing.stack_id,
                    },
                ));
            }
            Err(DeployError::Branch(StackBranchError::StackExists(sb_name)))
        }
        Err(err) => {
            if matches!(
                err,
                StackBranchError::InvalidArgument(_)
                    | StackBranchError::MemberNotFound { .. }
                    | StackBranchError::Unauthorized(_)
                    | StackBranchError::UnsupportedService(_)
            ) {
                let _ = client
                    .journal_deployment(branch_target, lease, JournalEntry::StackBranchCleared)
                    .await;
            }
            Err(DeployError::Branch(err))
        }
    }
}

async fn check_branch_record(
    client: &(impl BranchDeployClient + ?Sized),
    sb_name: &str,
    record: &DeploymentRecord,
    members: &[MemberSpec],
) -> Result<Option<StackRef>, DeployError> {
    if record.stack_branch().is_none() && members.is_empty() {
        return Ok(None);
    }
    let live = client.get_stack_branch(sb_name).await?;
    let owned = verify_branch_ownership(sb_name, record, live.as_ref(), OwnershipMode::Plan)?;
    if owned.is_some() {
        let existing = live.ok_or_else(|| {
            ownership_error(
                sb_name,
                StackBranchOwnershipError::LiveBranchMissing {
                    recorded_stack_id: owned.unwrap_or_default(),
                },
            )
        })?;
        verify_stack_branch(&existing, members)?;
        return Ok(Some(existing));
    }
    Ok(None)
}

struct EnsuredStackBranch {
    stack_branch: Option<StackRef>,
    transition: Option<OwnedBranchTransition>,
}

async fn ensure_stack_branch(
    client: &(impl BranchDeployClient + ?Sized),
    branch_target: &StackTarget,
    sb_name: &str,
    members: Vec<MemberSpec>,
    manager: &str,
    expected_prior: Option<(&DeploymentRecord, &Digest)>,
) -> Result<EnsuredStackBranch, DeployError> {
    let initial = client.load_deployment(branch_target).await?;
    if let Some((expected_rec, expected_digest)) = expected_prior
        && initial != *expected_rec
    {
        return Err(DeployError::Engine(EngineError::PlanStale {
            expected: expected_digest.clone(),
            actual: Digest::default(),
        }));
    }
    // Reject an unowned pre-existing branch or mismatched owned branch before acquiring a lease.
    if !matches!(
        initial.stack_branch(),
        Some(StackBranchBinding::PendingCreate { .. })
    ) {
        let existing = check_branch_record(client, sb_name, &initial, &members).await?;
        if existing.is_some() || members.is_empty() {
            return Ok(EnsuredStackBranch {
                stack_branch: existing,
                transition: None,
            });
        }
    }

    let lease = client
        .acquire_deployment_lease(branch_target, manager, false)
        .await?;
    let outcome = async {
        let record = client.load_deployment(branch_target).await?;
        if let Some((expected_rec, expected_digest)) = expected_prior
            && record != *expected_rec
        {
            let _ = check_branch_record(client, sb_name, &record, &members).await?;
            return Err(DeployError::Engine(EngineError::PlanStale {
                expected: expected_digest.clone(),
                actual: Digest::default(),
            }));
        }
        let req = match record.stack_branch() {
            Some(StackBranchBinding::PendingCreate {
                name,
                creation_token,
                as_of,
                members: pending_members,
            }) => {
                verify_branch_ownership(sb_name, &record, None, OwnershipMode::Plan)?;
                CreateStackReq {
                    name: name.clone(),
                    members: pending_members.clone(),
                    as_of: *as_of,
                    creation_token: Some(creation_token.clone()),
                }
            }
            _ => {
                let existing = check_branch_record(client, sb_name, &record, &members).await?;
                if existing.is_some() || members.is_empty() {
                    return Ok(EnsuredStackBranch {
                        stack_branch: existing,
                        transition: None,
                    });
                }
                let creation_token = generate_creation_token()?;
                let as_of = AsOfPoint::Latest;
                client
                    .journal_deployment(
                        branch_target,
                        &lease,
                        JournalEntry::StackBranchPendingCreate {
                            name: sb_name.to_owned(),
                            creation_token: creation_token.clone(),
                            as_of,
                            members: members.clone(),
                        },
                    )
                    .await?;
                CreateStackReq {
                    name: sb_name.to_owned(),
                    members: members.clone(),
                    as_of,
                    creation_token: Some(creation_token),
                }
            }
        };
        let created =
            create_and_record_stack_branch(client, branch_target, &lease, req, &members).await?;
        let transition = OwnedBranchTransition::new(
            record.stack_branch().cloned(),
            sb_name.to_owned(),
            created.stack_id.clone(),
        );
        Ok(EnsuredStackBranch {
            stack_branch: Some(created),
            transition,
        })
    }
    .await;
    let _ = client.release_deployment_lease(branch_target, &lease).await;
    outcome
}

fn main_physicals(main: &DeploymentRecord) -> BTreeSet<(crate::engine::ResourceKind, &str)> {
    main.inventory()
        .iter()
        .map(|(addr, item)| (addr.kind, item.physical.as_str()))
        .collect()
}

fn assert_no_main_graph_overlap(
    graph: &ResourceGraph,
    main: &DeploymentRecord,
) -> Result<(), DeployError> {
    let physicals = main_physicals(main);
    for node in graph.nodes().values() {
        if node.deletion != DeletionPolicy::Delete {
            return Err(DeployError::Engine(EngineError::Serialization(format!(
                "branch resource `{}` must enforce deletionPolicy = delete",
                node.addr
            ))));
        }
        if physicals.contains(&(node.addr.kind, node.physical.as_str())) {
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
    let physicals = main_physicals(main);
    let ids: BTreeSet<(crate::engine::ResourceKind, &str)> = main
        .inventory()
        .iter()
        .map(|(addr, item)| (addr.kind, item.id.as_str()))
        .collect();
    for (addr, item) in branch
        .inventory()
        .iter()
        .chain(branch.retiring().values().map(|r| (&r.addr, &r.old)))
    {
        if physicals.contains(&(addr.kind, item.physical.as_str()))
            || ids.contains(&(addr.kind, item.id.as_str()))
        {
            return Err(DeployError::MainInventoryOverlap {
                addr: addr.clone(),
                physical: item.physical.clone(),
            });
        }
    }
    for pending in branch.pending().values() {
        if physicals.contains(&(pending.addr.kind, pending.physical.as_str())) {
            return Err(DeployError::MainInventoryOverlap {
                addr: pending.addr.clone(),
                physical: pending.physical.clone(),
            });
        }
    }
    Ok(())
}

async fn prepare_branch(
    client: &(impl BranchDeployClient + ?Sized),
    spec: &ValidatedStack,
    branch: &BranchName,
    resolver_opts: &ResolverOptions,
) -> Result<(String, DeploymentRecord, StackTarget, String), DeployError> {
    validate_local(spec, branch)?;
    let account = spec
        .as_spec()
        .account
        .as_deref()
        .unwrap_or("root")
        .to_owned();
    let stack_name = resolver_opts
        .base_stack
        .as_deref()
        .unwrap_or(&spec.as_spec().name);
    let main = load_required_main(client, &account, stack_name).await?;
    let branch_target = StackTarget::new(&account, stack_name, branch.registry_target());
    let sb_name = stack_branch_name(stack_name, branch);
    Ok((account, main, branch_target, sb_name))
}

async fn resolve_existing_branch(
    client: &(impl BranchDeployClient + ?Sized),
    spec: &ValidatedStack,
    branch: &BranchName,
    resolver_opts: &ResolverOptions,
) -> Result<(DeploymentRecord, u64, StackTarget, BranchTarget), DeployError> {
    let (account, main, branch_target, sb_name) =
        prepare_branch(client, spec, branch, resolver_opts).await?;
    let branch_record = client.load_deployment(&branch_target).await?;
    let existing_branch = client.get_stack_branch(&sb_name).await?;
    verify_branch_ownership(
        &sb_name,
        &branch_record,
        existing_branch.as_ref(),
        OwnershipMode::Plan,
    )?;
    let resolver = BranchTarget::resolve_with_options(
        spec,
        &main,
        branch,
        client.region(),
        &account,
        existing_branch.as_ref(),
        resolver_opts,
    );
    Ok((main, branch_record.generation, branch_target, resolver))
}

/// Computes a read-only plan for a branch target without creating or mutating any stack branch.
pub async fn plan_branch(
    client: &(impl BranchDeployClient + ?Sized),
    spec: &ValidatedStack,
    branch: &BranchName,
    manager: &str,
    resolver_opts: &ResolverOptions,
) -> Result<Plan, DeployError> {
    let (main, base_generation, branch_target, resolver) =
        resolve_existing_branch(client, spec, branch, resolver_opts).await?;
    match lower(spec, &resolver) {
        Ok(graph) => {
            assert_no_main_graph_overlap(&graph, &main)?;
            let members = collect_branch_members(spec, &main).map_err(EngineError::PlanErrors)?;
            let branch_ctx = BranchPlanContext {
                target: branch_target.clone(),
                main_generation: main.generation,
                members,
            };
            Ok(client
                .plan_target_with_branch(&branch_target, &graph, manager, false, Some(&branch_ctx))
                .await?)
        }
        Err(EngineError::PlanErrors(errors)) => {
            let spec_digest = Digest(spec::digest(spec).to_string());
            let plan_digest =
                canonical_json_digest(&(&spec_digest, &errors)).map_err(DeployError::Engine)?;
            Ok(Plan {
                format: PLAN_FORMAT_V1.to_owned(),
                base_generation,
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

/// Computes read-only outputs for an already-converged branch target without acquiring a lease.
pub async fn branch_outputs(
    client: &(impl BranchDeployClient + ?Sized),
    spec: &ValidatedStack,
    branch: &BranchName,
    resolver_opts: &ResolverOptions,
) -> Result<BTreeMap<String, String>, DeployError> {
    let (main, _gen, _branch_target, resolver) =
        resolve_existing_branch(client, spec, branch, resolver_opts).await?;
    let graph = lower(spec, &resolver)?;
    assert_no_main_graph_overlap(&graph, &main)?;
    Ok(Outputs::for_target(
        spec,
        &graph,
        &resolver,
        client.endpoint(),
        client.region(),
    ))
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
    Ok(DriftReport::from_plan(plan))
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
    // 1. Validate locally before any remote call and require a main deployment.
    let (account, main, branch_target, sb_name) =
        prepare_branch(client, spec, branch, resolver_opts).await?;

    let expected_digest = client.expected_plan_digest().cloned();
    let initial_record = if expected_digest.is_some() {
        Some(client.load_deployment(&branch_target).await?)
    } else {
        None
    };
    let initial_live = if expected_digest.is_some() {
        client.get_stack_branch(&sb_name).await?
    } else {
        None
    };

    // Pre-check branch resolution rules (1, 4, 5) before creating any stack branch.
    // Match `plan_branch` when validating a reviewed plan against the live branch state.
    let preview = BranchTarget::resolve_with_options(
        spec,
        &main,
        branch,
        client.region(),
        &account,
        initial_live.as_ref(),
        resolver_opts,
    );
    let preview_graph = lower(spec, &preview)?;

    // 2. Ensure the CoW stack branch over main's supported data members (create-if-absent)
    //    and prove/record ownership by stack_id in the branch deployment record.
    let members = collect_branch_members(spec, &main).map_err(EngineError::PlanErrors)?;
    let branch_ctx = BranchPlanContext {
        target: branch_target.clone(),
        main_generation: main.generation,
        members: members.clone(),
    };
    if let (Some(expected), Some(record)) = (&expected_digest, &initial_record) {
        verify_branch_ownership(&sb_name, record, initial_live.as_ref(), OwnershipMode::Plan)?;
        assert_no_main_graph_overlap(&preview_graph, &main)?;
        let preview_plan = client
            .plan_target_with_branch(
                &branch_target,
                &preview_graph,
                manager,
                false,
                Some(&branch_ctx),
            )
            .await?;
        if preview_plan.plan_digest != *expected {
            return Err(DeployError::Engine(EngineError::PlanStale {
                expected: expected.clone(),
                actual: preview_plan.plan_digest,
            }));
        }
        if !preview_plan.errors.is_empty() {
            return Err(DeployError::Engine(EngineError::PlanErrors(
                preview_plan.errors,
            )));
        }
    }
    let expected_prior = initial_record.as_ref().zip(expected_digest.as_ref());
    let ensured = ensure_stack_branch(
        client,
        &branch_target,
        &sb_name,
        members,
        manager,
        expected_prior,
    )
    .await?;
    let stack_branch = ensured.stack_branch;

    // 3. Resolve through the single TargetResolver and apply to `branch/<name>`.
    let apply_ctx = if expected_digest.is_some() {
        if let Some(created) = &stack_branch {
            let live_after = client.get_stack_branch(&sb_name).await?;
            match live_after {
                Some(live) if live.stack_id == created.stack_id => {}
                Some(live) => {
                    return Err(ownership_error(
                        &sb_name,
                        StackBranchOwnershipError::StackIdMismatch {
                            recorded_stack_id: created.stack_id.clone(),
                            live_stack_id: live.stack_id,
                        },
                    ));
                }
                None => {
                    return Err(ownership_error(
                        &sb_name,
                        StackBranchOwnershipError::LiveBranchMissing {
                            recorded_stack_id: created.stack_id.clone(),
                        },
                    ));
                }
            }
        }
        let main_after = load_required_main(client, &account, &branch_target.stack).await?;
        let members_after =
            collect_branch_members(spec, &main_after).map_err(EngineError::PlanErrors)?;
        BranchApplyContext {
            plan: BranchPlanContext {
                target: branch_target.clone(),
                main_generation: main_after.generation,
                members: members_after,
            },
            transition: ensured.transition,
        }
    } else {
        BranchApplyContext {
            plan: branch_ctx,
            transition: None,
        }
    };
    let resolver = BranchTarget::resolve_with_options(
        spec,
        &main,
        branch,
        client.region(),
        &account,
        stack_branch.as_ref(),
        resolver_opts,
    );
    let graph = lower(spec, &resolver)?;
    assert_no_main_graph_overlap(&graph, &main)?;

    let apply = client
        .apply_target_with_branch(
            &branch_target,
            &graph,
            Some(spec),
            manager,
            false,
            Some(&apply_ctx),
        )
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
    let sb_name = stack_branch_name(stack, branch);

    let main_record = client.load_deployment(&main_target).await?;
    let branch_record = client.load_deployment(&branch_target).await?;
    let live_branch = client.get_stack_branch(&sb_name).await?;

    // Fail closed if the branch record ever references a physical name or ID owned by main.
    assert_no_main_record_overlap(&branch_record, &main_record)?;

    // Verify stack-branch ownership by recorded stack_id BEFORE deleting any branch resource.
    let owned_stack_id = verify_branch_ownership(
        &sb_name,
        &branch_record,
        live_branch.as_ref(),
        OwnershipMode::Destroy,
    )?;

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

    // 2. Conditionally delete the CoW stack branch; the registry CAS enforces expected_stack_id.
    let stack_branch_deleted = if let Some(expected_id) = owned_stack_id {
        match client.delete_stack_branch(&sb_name, &expected_id).await {
            Ok(()) => true,
            Err(StackBranchError::StackNotFound(_)) => false,
            Err(StackBranchError::StackIdMismatch {
                expected, actual, ..
            }) => {
                return Err(ownership_error(
                    &sb_name,
                    StackBranchOwnershipError::StackIdMismatch {
                        recorded_stack_id: expected,
                        live_stack_id: actual,
                    },
                ));
            }
            Err(err) => return Err(DeployError::Branch(err)),
        }
    } else {
        false
    };

    // 3. Clear the recorded stack-branch binding and delete the deployment record (idempotent).
    if branch_record.stack_branch().is_some() {
        let lease = client
            .acquire_deployment_lease(&branch_target, manager, true)
            .await?;
        let outcome = client
            .journal_deployment(&branch_target, &lease, JournalEntry::StackBranchCleared)
            .await;
        let _ = client
            .release_deployment_lease(&branch_target, &lease)
            .await;
        outcome.map_err(DeployError::State)?;
    }

    let deployment_deleted = has_deployment_record(&branch_record) || apply.is_some();
    client.delete_deployment(&branch_target).await?;

    Ok(BranchDestroyReport {
        target: branch_target,
        branch: branch.clone(),
        apply,
        stack_branch_deleted,
        deployment_deleted,
    })
}
