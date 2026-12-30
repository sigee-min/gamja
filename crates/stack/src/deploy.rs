//! Shared branch deployment orchestration (`deploy_branch`, `destroy_branch`, `plan_branch`,
//! `drift_branch`) called by both the CLI and operator.

use crate::{
    engine::{
        ApplyReport, DeletionPolicy, DeploymentRecord, Digest, DriftReport, EngineError,
        FailedChange, JournalEntry, Lease, PLAN_FORMAT_V1, PendingOp, PhysicalId, PhysicalName,
        Plan, ResourceAddr, ResourceGraph, StackBranchBinding, StackTarget, StateError,
        apply::{BranchApplyContext, OwnedBranchTransition},
        canonical_json_digest,
        plan::BranchPlanContext,
        types::{PhysicalIdentity, PhysicalOwners},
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
        branch: Option<&BranchPlanContext>,
    ) -> Result<Plan, EngineError>;

    async fn apply_target(
        &self,
        target: &StackTarget,
        graph: &ResourceGraph,
        spec: Option<&ValidatedStack>,
        manager: &str,
        destroy: bool,
        branch: Option<&BranchApplyContext>,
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

fn has_resources(record: &DeploymentRecord) -> bool {
    !record.inventory().is_empty() || !record.pending().is_empty() || !record.retiring().is_empty()
}

fn has_deployment_record(record: &DeploymentRecord) -> bool {
    record.generation > 0 || has_resources(record) || record.stack_branch().is_some()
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
    crate::engine::state::canonicalize_members(&mut actual);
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

fn verify_owned_stack_id<'a>(
    sb_name: &str,
    recorded_stack_id: &str,
    live: Option<&'a StackRef>,
    mode: OwnershipMode,
) -> Result<Option<&'a StackRef>, DeployError> {
    match live {
        None if mode == OwnershipMode::Plan => Err(ownership_error(
            sb_name,
            StackBranchOwnershipError::LiveBranchMissing {
                recorded_stack_id: recorded_stack_id.to_owned(),
            },
        )),
        None => Ok(None),
        Some(existing) if existing.stack_id != recorded_stack_id => Err(ownership_error(
            sb_name,
            StackBranchOwnershipError::StackIdMismatch {
                recorded_stack_id: recorded_stack_id.to_owned(),
                live_stack_id: existing.stack_id.clone(),
            },
        )),
        Some(existing) => Ok(Some(existing)),
    }
}

fn verify_branch_ownership<'a>(
    sb_name: &str,
    record: &DeploymentRecord,
    live: Option<&'a StackRef>,
    mode: OwnershipMode,
) -> Result<Option<&'a StackRef>, DeployError> {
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
        (Some(StackBranchBinding::Owned { stack_id, .. }), live) => {
            verify_owned_stack_id(sb_name, stack_id, live, mode)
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
        Err(err) => {
            let refusal = match err {
                StackBranchError::StackExists(_) => "StackExists",
                StackBranchError::InvalidArgument(_) => "InvalidArgument",
                StackBranchError::MemberNotFound { .. } => "MemberNotFound",
                StackBranchError::Unauthorized(_) => "Unauthorized",
                StackBranchError::UnsupportedService(_) => "UnsupportedService",
                _ => return Err(DeployError::Branch(err)),
            };
            // Never include request data or free-form rejection details in cleanup errors.
            client
                .journal_deployment(branch_target, lease, JournalEntry::StackBranchCleared)
                .await
                .map_err(|error| match error {
                    StateError::Storage(_) => StateError::Storage(format!(
                        "failed to clear stack branch create intent after {refusal}"
                    )),
                    other => other,
                })?;
            // Exact replay cannot return StackExists for our intent. Never adopt by name.
            if matches!(err, StackBranchError::StackExists(_)) {
                if let Ok(Some(existing)) = client.get_stack_branch(&sb_name).await {
                    return Err(ownership_error(
                        &sb_name,
                        StackBranchOwnershipError::MissingRecordedStackId {
                            live_stack_id: existing.stack_id,
                        },
                    ));
                }
                return Err(DeployError::Branch(StackBranchError::StackExists(sb_name)));
            }
            Err(DeployError::Branch(err))
        }
    }
}

fn plan_stale(expected: &Digest, actual: Digest) -> DeployError {
    DeployError::Engine(EngineError::PlanStale {
        expected: expected.clone(),
        actual,
    })
}

async fn ensure_stack_branch(
    client: &(impl BranchDeployClient + ?Sized),
    branch_target: &StackTarget,
    sb_name: &str,
    members: &[MemberSpec],
    manager: &str,
    expected_prior: Option<(&DeploymentRecord, &Digest)>,
) -> Result<(Option<StackRef>, Option<OwnedBranchTransition>), DeployError> {
    use std::ops::ControlFlow::{Break, Continue};

    let load_checked = || async {
        let record = client.load_deployment(branch_target).await?;
        let stale = expected_prior.filter(|(prior, _)| record != **prior);
        let binding = record.stack_branch();
        if stale.is_none() && binding.is_some_and(StackBranchBinding::is_pending) {
            return Ok(Continue(record));
        }
        let live = if binding.is_none() && members.is_empty() {
            None
        } else {
            client.get_stack_branch(sb_name).await?
        };
        if let Some(existing) =
            verify_branch_ownership(sb_name, &record, live.as_ref(), OwnershipMode::Plan)?
        {
            verify_stack_branch(existing, members)?;
        }
        if let Some((_, digest)) = stale {
            return Err(plan_stale(digest, Digest::default()));
        }
        Ok(if live.is_some() || members.is_empty() {
            Break(live)
        } else {
            Continue(record)
        })
    };
    if let Break(existing) = load_checked().await? {
        return Ok((existing, None));
    }

    let lease = client
        .acquire_deployment_lease(branch_target, manager, false)
        .await?;
    let outcome = async {
        let record = match load_checked().await? {
            Break(existing) => return Ok((existing, None)),
            Continue(record) => record,
        };
        let (creation_token, as_of, request_members) = match record.stack_branch() {
            Some(StackBranchBinding::PendingCreate {
                creation_token,
                as_of,
                members,
                ..
            }) => {
                verify_branch_ownership(sb_name, &record, None, OwnershipMode::Plan)?;
                (creation_token.clone(), *as_of, members.as_slice())
            }
            _ => {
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
                            members: members.to_vec(),
                        },
                    )
                    .await?;
                (creation_token, as_of, members)
            }
        };
        let req = CreateStackReq {
            name: sb_name.to_owned(),
            members: request_members.to_vec(),
            as_of,
            creation_token: Some(creation_token),
        };
        let created =
            create_and_record_stack_branch(client, branch_target, &lease, req, members).await?;
        let transition = OwnedBranchTransition::new(
            record.stack_branch().cloned(),
            sb_name.to_owned(),
            created.stack_id.clone(),
        );
        Ok((Some(created), transition))
    }
    .await;
    let _ = client.release_deployment_lease(branch_target, &lease).await;
    outcome
}

struct Claim<'a> {
    addr: &'a ResourceAddr,
    physical: &'a PhysicalName,
    identity: PhysicalIdentity<'a>,
    id: Option<&'a PhysicalId>,
}

// A replacement retains the old identity. Its new name, like a create's,
// is reserved even when no driver result has been recorded yet.
fn claims(record: &DeploymentRecord) -> impl Iterator<Item = Claim<'_>> {
    let stored = record
        .inventory()
        .iter()
        .chain(record.retiring().values().map(|r| (&r.addr, &r.old)))
        .chain(record.pending().values().filter_map(|p| match &p.op {
            PendingOp::Replace { old, .. } => Some((&p.addr, old)),
            _ => None,
        }))
        .map(|(addr, item)| Claim {
            addr,
            physical: &item.physical,
            identity: PhysicalIdentity::stored(addr.kind, item),
            id: Some(&item.id),
        });
    stored.chain(record.pending().values().map(|p| Claim {
        addr: &p.addr,
        physical: &p.physical,
        identity: PhysicalIdentity::desired(p.addr.kind, p.physical.as_str(), &p.desired),
        id: match &p.op {
            PendingOp::Update { id }
            | PendingOp::Delete { id }
            | PendingOp::DisableRetain { id }
            | PendingOp::Adopt { id } => Some(id),
            PendingOp::Create | PendingOp::Replace { .. } | PendingOp::Orphan => None,
        },
    }))
}

fn assert_no_main_overlap<'a>(
    main: &DeploymentRecord,
    branch: impl Iterator<Item = Claim<'a>>,
) -> Result<(), DeployError> {
    let mut names = PhysicalOwners::default();
    let mut ids = BTreeSet::new();
    for claim in claims(main) {
        names.insert(claim.identity, claim.addr);
        if let Some(id) = claim.id {
            ids.insert((claim.addr.kind, id));
        }
    }
    for claim in branch {
        if names.find(claim.identity, None).is_some()
            || claim
                .id
                .is_some_and(|id| ids.contains(&(claim.addr.kind, id)))
        {
            return Err(DeployError::MainInventoryOverlap {
                addr: claim.addr.clone(),
                physical: claim.physical.clone(),
            });
        }
    }
    Ok(())
}

fn assert_no_main_graph_overlap(
    graph: &ResourceGraph,
    main: &DeploymentRecord,
) -> Result<(), DeployError> {
    for node in graph.nodes().values() {
        if node.deletion != DeletionPolicy::Delete {
            return Err(DeployError::Engine(EngineError::Serialization(format!(
                "branch resource `{}` must enforce deletionPolicy = delete",
                node.addr
            ))));
        }
    }
    assert_no_main_overlap(
        main,
        graph.nodes().values().map(|node| Claim {
            addr: &node.addr,
            physical: &node.physical,
            identity: PhysicalIdentity::desired(
                node.addr.kind,
                node.physical.as_str(),
                &node.desired,
            ),
            id: None,
        }),
    )
}

struct PreparedBranch<'a, C: ?Sized> {
    client: &'a C,
    spec: &'a ValidatedStack,
    branch: &'a BranchName,
    opts: &'a ResolverOptions,
    main: DeploymentRecord,
    target: StackTarget,
    name: String,
}

impl<'a, C: BranchDeployClient + ?Sized> PreparedBranch<'a, C> {
    async fn load(
        client: &'a C,
        spec: &'a ValidatedStack,
        branch: &'a BranchName,
        opts: &'a ResolverOptions,
    ) -> Result<Self, DeployError> {
        spec::validate_for_branch(spec, branch).map_err(DeployError::Validation)?;
        ResolvedStackSpec::try_from(spec.clone()).map_err(|e| DeployError::Validation(vec![e]))?;
        let account = spec.as_spec().account.as_deref().unwrap_or("root");
        let stack = opts.base_stack.as_deref().unwrap_or(&spec.as_spec().name);
        Ok(Self {
            client,
            spec,
            branch,
            opts,
            main: load_required_main(client, account, stack).await?,
            target: StackTarget::new(account, stack, branch.registry_target()),
            name: stack_branch_name(stack, branch),
        })
    }

    async fn snapshot(&self) -> Result<(DeploymentRecord, Option<StackRef>), DeployError> {
        Ok((
            self.client.load_deployment(&self.target).await?,
            self.client.get_stack_branch(&self.name).await?,
        ))
    }

    async fn existing(&self) -> Result<(u64, Option<StackRef>), DeployError> {
        let (record, live) = self.snapshot().await?;
        verify_branch_ownership(&self.name, &record, live.as_ref(), OwnershipMode::Plan)?;
        Ok((record.generation, live))
    }

    fn lower(&self, live: Option<&StackRef>) -> Result<(BranchTarget, ResourceGraph), DeployError> {
        let resolver = BranchTarget::resolve_with_options(
            self.spec,
            &self.main,
            self.branch,
            self.client.region(),
            &self.target.account,
            live,
            self.opts,
        );
        let graph = lower(self.spec, &resolver)?;
        assert_no_main_graph_overlap(&graph, &self.main)?;
        Ok((resolver, graph))
    }

    async fn plan(
        &self,
        graph: &ResourceGraph,
        manager: &str,
        ctx: &BranchPlanContext,
    ) -> Result<Plan, DeployError> {
        Ok(self
            .client
            .plan_target(&self.target, graph, manager, false, Some(ctx))
            .await?)
    }

    fn plan_context(&self, resolver: &BranchTarget) -> BranchPlanContext {
        BranchPlanContext {
            target: self.target.clone(),
            main_generation: self.main.generation,
            members: resolver.member_specs(),
        }
    }
}

/// Computes a read-only plan for a branch target without creating or mutating any stack branch.
pub async fn plan_branch(
    client: &(impl BranchDeployClient + ?Sized),
    spec: &ValidatedStack,
    branch: &BranchName,
    manager: &str,
    resolver_opts: &ResolverOptions,
) -> Result<Plan, DeployError> {
    let prepared = PreparedBranch::load(client, spec, branch, resolver_opts).await?;
    let (base_generation, live) = prepared.existing().await?;
    match prepared.lower(live.as_ref()) {
        Ok((resolver, graph)) => {
            let ctx = prepared.plan_context(&resolver);
            prepared.plan(&graph, manager, &ctx).await
        }
        Err(DeployError::Engine(EngineError::PlanErrors(errors))) => {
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
                retained_indexes: Vec::new(),
                recovery_entries: 0,
            })
        }
        Err(err) => Err(err),
    }
}

/// Computes read-only outputs for an already-converged branch target without acquiring a lease.
pub async fn branch_outputs(
    client: &(impl BranchDeployClient + ?Sized),
    spec: &ValidatedStack,
    branch: &BranchName,
    resolver_opts: &ResolverOptions,
) -> Result<BTreeMap<String, String>, DeployError> {
    let prepared = PreparedBranch::load(client, spec, branch, resolver_opts).await?;
    let (_, live) = prepared.existing().await?;
    let (resolver, graph) = prepared.lower(live.as_ref())?;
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
    let prepared = PreparedBranch::load(client, spec, branch, resolver_opts).await?;
    let initial_record;
    let (expected_prior, initial_live) = if let Some(expected) = client.expected_plan_digest() {
        let (record, live) = prepared.snapshot().await?;
        initial_record = record;
        (Some((&initial_record, expected)), live)
    } else {
        (None, None)
    };

    let (preview, preview_graph) = prepared.lower(initial_live.as_ref())?;
    let mut plan_ctx = prepared.plan_context(&preview);
    if let Some((record, expected)) = expected_prior {
        verify_branch_ownership(
            &prepared.name,
            record,
            initial_live.as_ref(),
            OwnershipMode::Plan,
        )?;
        let preview_plan = prepared.plan(&preview_graph, manager, &plan_ctx).await?;
        if preview_plan.plan_digest != *expected {
            return Err(plan_stale(expected, preview_plan.plan_digest));
        }
        if !preview_plan.errors.is_empty() {
            return Err(DeployError::Engine(EngineError::PlanErrors(
                preview_plan.errors,
            )));
        }
    }
    let (stack_branch, ensured_transition) = ensure_stack_branch(
        client,
        &prepared.target,
        &prepared.name,
        &plan_ctx.members,
        manager,
        expected_prior,
    )
    .await?;

    let (resolver, graph) = if stack_branch == initial_live {
        (preview, preview_graph)
    } else {
        prepared.lower(stack_branch.as_ref())?
    };

    let mut transition = None;
    if expected_prior.is_some() {
        if let Some(created) = &stack_branch {
            let live_after = client.get_stack_branch(&prepared.name).await?;
            verify_owned_stack_id(
                &prepared.name,
                &created.stack_id,
                live_after.as_ref(),
                OwnershipMode::Plan,
            )?;
            transition = ensured_transition.and_then(|t| {
                t.with_receipt(created, client.region(), resolver.branch_members().to_vec())
            });
        }
        let main_after =
            load_required_main(client, &prepared.target.account, &prepared.target.stack).await?;
        plan_ctx.main_generation = main_after.generation;
        plan_ctx.members =
            collect_branch_members(spec, &main_after).map_err(EngineError::PlanErrors)?;
    }
    let apply_ctx = BranchApplyContext {
        plan: plan_ctx,
        transition,
    };

    let apply = client
        .apply_target(
            &prepared.target,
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
        target: prepared.target,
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
    assert_no_main_overlap(&main_record, claims(&branch_record))?;

    // Verify stack-branch ownership by recorded stack_id BEFORE deleting any branch resource.
    let owned_stack_id = verify_branch_ownership(
        &sb_name,
        &branch_record,
        live_branch.as_ref(),
        OwnershipMode::Destroy,
    )?
    .map(|b| b.stack_id.clone());

    // 1. Delete every branch-local resource via the shared reconcile engine.
    let apply = if has_resources(&branch_record) {
        let empty = ResourceGraph::new(vec![]).map_err(EngineError::from)?;
        let report = client
            .apply_target(&branch_target, &empty, None, manager, true, None)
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
        outcome?;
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
