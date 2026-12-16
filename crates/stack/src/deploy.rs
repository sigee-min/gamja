//! Shared branch deployment orchestration (`deploy_branch`, `destroy_branch`, `plan_branch`,
//! `drift_branch`) called by both the CLI and operator.

use crate::{
    engine::{
        ApplyReport, ChangeAction, DeletionPolicy, DeploymentRecord, Digest, DriftReport,
        EngineError, FailedChange, JournalEntry, Lease, PLAN_FORMAT_V1, PhysicalName, Plan,
        ResourceAddr, ResourceGraph, StackBranchBinding, StackTarget, StateError,
        canonical_json_digest,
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

fn sorted_member_specs(existing: &StackRef) -> Vec<MemberSpec> {
    let mut actual: Vec<MemberSpec> = existing
        .members
        .iter()
        .map(|m| MemberSpec::new(m.service, &m.resource))
        .collect();
    actual.sort();
    actual.dedup();
    actual
}

fn members_digest(members: &[MemberSpec]) -> Result<Digest, DeployError> {
    canonical_json_digest(&members).map_err(DeployError::Engine)
}

fn verify_stack_branch(existing: &StackRef, expected: &[MemberSpec]) -> Result<(), DeployError> {
    if existing.state != StackState::Ready {
        return Err(DeployError::BranchNotReady {
            name: existing.name.clone(),
            state: existing.state,
        });
    }
    if sorted_member_specs(existing) != expected {
        return Err(DeployError::BranchMemberMismatch {
            name: existing.name.clone(),
        });
    }
    Ok(())
}

fn verify_plan_branch_ownership(
    sb_name: &str,
    branch_record: &DeploymentRecord,
    live: Option<&StackRef>,
) -> Result<(), DeployError> {
    match (branch_record.stack_branch(), live) {
        (None, None) => Ok(()),
        (None, Some(existing)) => Err(ownership_error(
            sb_name,
            if has_deployment_record(branch_record) {
                StackBranchOwnershipError::MissingRecordedStackId {
                    live_stack_id: existing.stack_id.clone(),
                }
            } else {
                StackBranchOwnershipError::MissingDeploymentRecord {
                    live_stack_id: existing.stack_id.clone(),
                }
            },
        )),
        (Some(StackBranchBinding::PendingCreate { name, .. }), _) => {
            if name != sb_name {
                return Err(ownership_error(
                    sb_name,
                    StackBranchOwnershipError::BranchNameMismatch {
                        recorded_name: name.clone(),
                        expected_name: sb_name.to_owned(),
                    },
                ));
            }
            Ok(())
        }
        (Some(StackBranchBinding::Owned { name, stack_id }), None) => {
            if name != sb_name {
                return Err(ownership_error(
                    sb_name,
                    StackBranchOwnershipError::BranchNameMismatch {
                        recorded_name: name.clone(),
                        expected_name: sb_name.to_owned(),
                    },
                ));
            }
            Err(ownership_error(
                sb_name,
                StackBranchOwnershipError::LiveBranchMissing {
                    recorded_stack_id: stack_id.clone(),
                },
            ))
        }
        (Some(StackBranchBinding::Owned { name, stack_id }), Some(existing)) => {
            if name != sb_name {
                return Err(ownership_error(
                    sb_name,
                    StackBranchOwnershipError::BranchNameMismatch {
                        recorded_name: name.clone(),
                        expected_name: sb_name.to_owned(),
                    },
                ));
            }
            if existing.stack_id != *stack_id {
                return Err(ownership_error(
                    sb_name,
                    StackBranchOwnershipError::StackIdMismatch {
                        recorded_stack_id: stack_id.clone(),
                        live_stack_id: existing.stack_id.clone(),
                    },
                ));
            }
            Ok(())
        }
    }
}

fn verify_destroy_branch_ownership(
    sb_name: &str,
    branch_record: &DeploymentRecord,
    live: Option<&StackRef>,
) -> Result<Option<String>, DeployError> {
    if let Some(binding) = branch_record.stack_branch()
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
    let Some(existing) = live else {
        return Ok(None);
    };
    if !has_deployment_record(branch_record) {
        return Err(ownership_error(
            sb_name,
            StackBranchOwnershipError::MissingDeploymentRecord {
                live_stack_id: existing.stack_id.clone(),
            },
        ));
    }
    match branch_record.stack_branch() {
        None => Err(ownership_error(
            sb_name,
            StackBranchOwnershipError::MissingRecordedStackId {
                live_stack_id: existing.stack_id.clone(),
            },
        )),
        Some(StackBranchBinding::PendingCreate { .. }) => Err(ownership_error(
            sb_name,
            StackBranchOwnershipError::UnconfirmedCreateIntent {
                live_stack_id: existing.stack_id.clone(),
            },
        )),
        Some(StackBranchBinding::Owned { stack_id, .. }) => {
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

async fn journal_branch_entry(
    client: &(impl BranchDeployClient + ?Sized),
    branch_target: &StackTarget,
    manager: &str,
    destroy: bool,
    entry: JournalEntry,
) -> Result<(), DeployError> {
    let lease = client
        .acquire_deployment_lease(branch_target, manager, destroy)
        .await?;
    let outcome = client
        .journal_deployment(branch_target, &lease, entry)
        .await;
    let _ = client.release_deployment_lease(branch_target, &lease).await;
    outcome.map_err(DeployError::State)
}

async fn create_and_record_stack_branch(
    client: &(impl BranchDeployClient + ?Sized),
    branch_target: &StackTarget,
    lease: &Lease,
    sb_name: &str,
    members: Vec<MemberSpec>,
) -> Result<StackRef, DeployError> {
    let req = CreateStackReq {
        name: sb_name.to_owned(),
        members: members.clone(),
        as_of: AsOfPoint::Latest,
    };
    match client.create_stack_branch(req).await {
        Ok(created) => {
            client
                .journal_deployment(
                    branch_target,
                    lease,
                    JournalEntry::StackBranchOwned {
                        name: sb_name.to_owned(),
                        stack_id: created.stack_id.clone(),
                    },
                )
                .await?;
            verify_stack_branch(&created, &members)?;
            Ok(created)
        }
        Err(StackBranchError::StackExists(_)) => {
            // Our create definitely did not create this branch; clear our intent so a retry
            // cannot adopt the foreign branch.
            let _ = client
                .journal_deployment(branch_target, lease, JournalEntry::StackBranchCleared)
                .await;
            if let Ok(Some(existing)) = client.get_stack_branch(sb_name).await {
                return Err(ownership_error(
                    sb_name,
                    StackBranchOwnershipError::MissingRecordedStackId {
                        live_stack_id: existing.stack_id,
                    },
                ));
            }
            Err(DeployError::Branch(StackBranchError::StackExists(
                sb_name.to_owned(),
            )))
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

async fn verify_owned_stack_branch(
    client: &(impl BranchDeployClient + ?Sized),
    sb_name: &str,
    recorded_name: &str,
    recorded_stack_id: &str,
    members: &[MemberSpec],
) -> Result<StackRef, DeployError> {
    if recorded_name != sb_name {
        return Err(ownership_error(
            sb_name,
            StackBranchOwnershipError::BranchNameMismatch {
                recorded_name: recorded_name.to_owned(),
                expected_name: sb_name.to_owned(),
            },
        ));
    }
    let Some(existing) = client.get_stack_branch(sb_name).await? else {
        return Err(ownership_error(
            sb_name,
            StackBranchOwnershipError::LiveBranchMissing {
                recorded_stack_id: recorded_stack_id.to_owned(),
            },
        ));
    };
    if existing.stack_id != recorded_stack_id {
        return Err(ownership_error(
            sb_name,
            StackBranchOwnershipError::StackIdMismatch {
                recorded_stack_id: recorded_stack_id.to_owned(),
                live_stack_id: existing.stack_id,
            },
        ));
    }
    verify_stack_branch(&existing, members)?;
    Ok(existing)
}

async fn ensure_stack_branch(
    client: &(impl BranchDeployClient + ?Sized),
    branch_target: &StackTarget,
    sb_name: &str,
    members: Vec<MemberSpec>,
    manager: &str,
) -> Result<StackRef, DeployError> {
    let initial = client.load_deployment(branch_target).await?;
    match initial.stack_branch() {
        Some(StackBranchBinding::Owned { name, stack_id }) => {
            return verify_owned_stack_branch(client, sb_name, name, stack_id, &members).await;
        }
        None => {
            // Reject an unowned pre-existing branch before acquiring a lease or writing any header.
            if let Some(existing) = client.get_stack_branch(sb_name).await? {
                return Err(ownership_error(
                    sb_name,
                    if has_deployment_record(&initial) {
                        StackBranchOwnershipError::MissingRecordedStackId {
                            live_stack_id: existing.stack_id,
                        }
                    } else {
                        StackBranchOwnershipError::MissingDeploymentRecord {
                            live_stack_id: existing.stack_id,
                        }
                    },
                ));
            }
        }
        Some(StackBranchBinding::PendingCreate { .. }) => {}
    }

    let lease = client
        .acquire_deployment_lease(branch_target, manager, false)
        .await?;
    let outcome = ensure_stack_branch_leased(client, branch_target, &lease, sb_name, members).await;
    let _ = client.release_deployment_lease(branch_target, &lease).await;
    outcome
}

async fn ensure_stack_branch_leased(
    client: &(impl BranchDeployClient + ?Sized),
    branch_target: &StackTarget,
    lease: &Lease,
    sb_name: &str,
    members: Vec<MemberSpec>,
) -> Result<StackRef, DeployError> {
    let record = client.load_deployment(branch_target).await?;
    match record.stack_branch() {
        Some(StackBranchBinding::Owned { name, stack_id }) => {
            verify_owned_stack_branch(client, sb_name, name, stack_id, &members).await
        }
        None => {
            if let Some(existing) = client.get_stack_branch(sb_name).await? {
                return Err(ownership_error(
                    sb_name,
                    if has_deployment_record(&record) {
                        StackBranchOwnershipError::MissingRecordedStackId {
                            live_stack_id: existing.stack_id,
                        }
                    } else {
                        StackBranchOwnershipError::MissingDeploymentRecord {
                            live_stack_id: existing.stack_id,
                        }
                    },
                ));
            }
            let digest = members_digest(&members)?;
            client
                .journal_deployment(
                    branch_target,
                    lease,
                    JournalEntry::StackBranchPendingCreate {
                        name: sb_name.to_owned(),
                        members_digest: digest,
                    },
                )
                .await?;
            create_and_record_stack_branch(client, branch_target, lease, sb_name, members).await
        }
        Some(StackBranchBinding::PendingCreate {
            name: pending_name,
            members_digest: pending_digest,
        }) => {
            if pending_name != sb_name {
                return Err(ownership_error(
                    sb_name,
                    StackBranchOwnershipError::BranchNameMismatch {
                        recorded_name: pending_name.clone(),
                        expected_name: sb_name.to_owned(),
                    },
                ));
            }
            let current_digest = members_digest(&members)?;
            if let Some(existing) = client.get_stack_branch(sb_name).await? {
                verify_stack_branch(&existing, &members)?;
                let actual_digest = members_digest(&sorted_member_specs(&existing))?;
                if actual_digest != *pending_digest {
                    return Err(DeployError::BranchMemberMismatch {
                        name: existing.name,
                    });
                }
                client
                    .journal_deployment(
                        branch_target,
                        lease,
                        JournalEntry::StackBranchOwned {
                            name: sb_name.to_owned(),
                            stack_id: existing.stack_id.clone(),
                        },
                    )
                    .await?;
                return Ok(existing);
            }
            if *pending_digest != current_digest {
                client
                    .journal_deployment(
                        branch_target,
                        lease,
                        JournalEntry::StackBranchPendingCreate {
                            name: sb_name.to_owned(),
                            members_digest: current_digest,
                        },
                    )
                    .await?;
            }
            create_and_record_stack_branch(client, branch_target, lease, sb_name, members).await
        }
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
    let branch_target = StackTarget::new(account, stack_name, branch.registry_target());
    let branch_record = client.load_deployment(&branch_target).await?;
    let sb_name = stack_branch_name(stack_name, branch);
    let existing_branch = client.get_stack_branch(&sb_name).await?;
    verify_plan_branch_ownership(&sb_name, &branch_record, existing_branch.as_ref())?;
    let resolver = BranchTarget::resolve_with_options(
        spec,
        &main,
        branch,
        client.region(),
        account,
        existing_branch.as_ref(),
        resolver_opts,
    );
    match lower(spec, &resolver) {
        Ok(graph) => {
            assert_no_main_graph_overlap(&graph, &main)?;
            Ok(client
                .plan_target(&branch_target, &graph, manager, false)
                .await?)
        }
        Err(EngineError::PlanErrors(errors)) => {
            let spec_digest = Digest(spec::digest(spec).to_string());
            let plan_digest =
                canonical_json_digest(&(&spec_digest, &errors)).map_err(DeployError::Engine)?;
            Ok(Plan {
                format: PLAN_FORMAT_V1.to_owned(),
                base_generation: branch_record.generation,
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

    // 2. Ensure the CoW stack branch over main's supported data members (create-if-absent)
    //    and prove/record ownership by stack_id in the branch deployment record.
    let branch_target = StackTarget::new(account, stack_name, branch.registry_target());
    let members = collect_branch_members(spec, &main).map_err(EngineError::PlanErrors)?;
    let sb_name = stack_branch_name(stack_name, branch);
    let stack_branch = if members.is_empty() {
        None
    } else {
        Some(ensure_stack_branch(client, &branch_target, &sb_name, members, manager).await?)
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
    let sb_name = stack_branch_name(stack, branch);

    let main_record = client.load_deployment(&main_target).await?;
    let branch_record = client.load_deployment(&branch_target).await?;
    let live_branch = client.get_stack_branch(&sb_name).await?;

    // Fail closed if the branch record ever references a physical name or ID owned by main.
    assert_no_main_record_overlap(&branch_record, &main_record)?;

    // Verify stack-branch ownership by recorded stack_id BEFORE deleting any branch resource.
    let owned_stack_id =
        verify_destroy_branch_ownership(&sb_name, &branch_record, live_branch.as_ref())?;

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

    // 2. Delete the CoW stack branch only if our recorded stack_id still matches the live branch.
    let stack_branch_deleted = if let Some(expected_id) = owned_stack_id {
        match client.get_stack_branch(&sb_name).await? {
            Some(live_now) if live_now.stack_id == expected_id => {
                match client.delete_stack_branch(&sb_name).await {
                    Ok(()) => true,
                    Err(StackBranchError::StackNotFound(_)) => false,
                    Err(err) => return Err(DeployError::Branch(err)),
                }
            }
            Some(live_now) => {
                return Err(ownership_error(
                    &sb_name,
                    StackBranchOwnershipError::StackIdMismatch {
                        recorded_stack_id: expected_id,
                        live_stack_id: live_now.stack_id,
                    },
                ));
            }
            None => false,
        }
    } else {
        false
    };

    // 3. Clear the recorded stack-branch binding and delete the deployment record (idempotent).
    if branch_record.stack_branch().is_some() {
        journal_branch_entry(
            client,
            &branch_target,
            manager,
            true,
            JournalEntry::StackBranchCleared,
        )
        .await?;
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
