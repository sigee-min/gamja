//! Lease-fenced, DAG-ordered, crash-resumable reconcile apply execution.

use crate::branch_policy::unbind_created_branch_iam_policy;
use crate::engine::digest::canonical_json_digest;
use crate::engine::driver::{DriverRegistry, MutationFence};
use crate::engine::error::{EngineError, StateError};
use crate::engine::execute::{
    ExecContext, NodeExecInput, execute_node_change, execute_prune_item, execute_retirement,
};
use crate::engine::graph::ResourceGraph;
use crate::engine::plan::{BranchPlanContext, Cleanup, EvaluatedPlan, PriorView, plan_with_record};
use crate::engine::state::{
    DeploymentRecord, StackBranchBinding, StackStatePort, StackTarget, validate_pending_create,
};
use crate::engine::types::{
    AppliedChange, ApplyOptions, ApplyReport, DependencyBinding, FailedChange, FieldDiff,
    PhysicalId, ResourceAddr, ResourceKind,
};
use crate::target::BranchMemberEntry;
use contracts::branch_stack::{MemberService, StackRef, StackState};
use futures_util::stream::{FuturesUnordered, StreamExt};
use parking_lot::Mutex;
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::future::Future;

fn has_branch_prefix(branch_id: &str, stack_id: &str, service: MemberService) -> bool {
    branch_id
        .strip_prefix("stk/")
        .and_then(|s| s.strip_prefix(stack_id))
        .and_then(|s| s.strip_prefix('/'))
        .and_then(|s| s.strip_prefix(service.as_str()))
        .is_some_and(|s| s.starts_with('/'))
}

fn distinct<T: Ord>(mut values: Vec<T>) -> bool {
    values.sort_unstable();
    values.windows(2).all(|w| w[0] != w[1])
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct BranchCreateReceipt {
    region: String,
    account: String,
    members: Vec<BranchMemberEntry>,
}

/// Exact `stack_branch` creation transition (`None` or `PendingCreate` -> `Owned`)
/// proved under the deployment lease and journal protocol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedBranchTransition {
    before: Option<StackBranchBinding>,
    name: String,
    stack_id: String,
    receipt: Option<BranchCreateReceipt>,
}

impl OwnedBranchTransition {
    /// Constructs a proved transition only from `None` or a matching `PendingCreate` to `Owned`.
    pub fn new(before: Option<StackBranchBinding>, name: String, stack_id: String) -> Option<Self> {
        if name.is_empty() || stack_id.is_empty() {
            return None;
        }
        match &before {
            None => {}
            Some(StackBranchBinding::PendingCreate { name: n, .. }) if n == &name => {}
            _ => return None,
        }
        Some(Self {
            before,
            name,
            stack_id,
            receipt: None,
        })
    }

    /// Binds a verified creation receipt and resolved member entries for IAM policy verification.
    pub fn with_receipt(
        mut self,
        receipt: &StackRef,
        region: &str,
        members: Vec<BranchMemberEntry>,
    ) -> Option<Self> {
        if receipt.state != StackState::Ready
            || receipt.name != self.name
            || receipt.stack_id != self.stack_id
            || receipt.region != region
            || receipt.members.len() != members.len()
        {
            return None;
        }
        let rm = &receipt.members;
        if rm
            .iter()
            .any(|m| !has_branch_prefix(m.branch_id.as_str(), &self.stack_id, m.service))
            || !distinct(rm.iter().map(|m| m.branch_id.as_str()).collect())
            || !distinct(members.iter().map(|m| &m.addr).collect())
        {
            return None;
        }
        let mut by_key = Vec::with_capacity(rm.len());
        for m in rm {
            by_key.push((m.service, m.resource.as_str(), Some(m.branch_id.as_str())));
        }
        by_key.sort_unstable_by_key(|&(s, r, _)| (s, r));
        if by_key
            .windows(2)
            .any(|w| (w[0].0, w[0].1) == (w[1].0, w[1].1))
        {
            return None;
        }
        for m in &members {
            let k = (m.service, m.physical.as_str());
            let i = by_key.binary_search_by_key(&k, |&(s, r, _)| (s, r)).ok();
            if i.and_then(|i| by_key[i].2.take()) != m.branch_id.as_deref() {
                return None;
            }
        }
        self.receipt = Some(BranchCreateReceipt {
            region: region.to_owned(),
            account: receipt.account.clone(),
            members,
        });
        Some(self)
    }

    fn prior_digest_matches(
        &self,
        evaluated: &EvaluatedPlan<'_>,
        original: &DeploymentRecord,
        graph: &ResourceGraph,
        branch_plan: Option<&BranchPlanContext>,
        expected: &crate::engine::Digest,
    ) -> Option<Result<bool, EngineError>> {
        let matches_owned = |record: &DeploymentRecord| {
            matches!(
                record.stack_branch(),
                Some(StackBranchBinding::Owned { name, stack_id })
                    if *name == self.name && *stack_id == self.stack_id
            )
        };
        if !matches_owned(original) || !matches_owned(&evaluated.record) {
            return None;
        }
        let prior_branch = match &self.before {
            None => None,
            Some(
                binding @ StackBranchBinding::PendingCreate {
                    name,
                    creation_token,
                    as_of,
                    members,
                },
            ) => {
                match validate_pending_create(name, creation_token, *as_of, Cow::Borrowed(members))
                    .ok()?
                {
                    Cow::Borrowed(_) => Some(Cow::Borrowed(binding)),
                    Cow::Owned(members) => Some(Cow::Owned(StackBranchBinding::PendingCreate {
                        name: name.clone(),
                        creation_token: creation_token.clone(),
                        as_of: *as_of,
                        members,
                    })),
                }
            }
            Some(StackBranchBinding::Owned { .. }) => return None,
        };
        if let Some(receipt) = &self.receipt {
            let plan = branch_plan?;
            if receipt.account != plan.target.account {
                return None;
            }
            let mut r: Vec<_> = receipt
                .members
                .iter()
                .map(|m| (m.service, m.physical.as_str()))
                .collect();
            r.sort_unstable();
            r.dedup();
            let mut p: Vec<_> = plan
                .members
                .iter()
                .map(|m| (m.service, m.resource.as_str()))
                .collect();
            p.sort_unstable();
            if r != p {
                return None;
            }
        }
        let mut prior_policies = BTreeMap::new();
        if branch_plan.is_some_and(|p| !p.members.is_empty()) {
            for (addr, node) in graph
                .nodes()
                .iter()
                .filter(|(a, _)| a.kind == ResourceKind::IamPolicy)
            {
                let receipt = self.receipt.as_ref()?;
                let prior_desired = unbind_created_branch_iam_policy(
                    addr,
                    &node.desired,
                    &receipt.region,
                    &receipt.account,
                    &receipt.members,
                )?;
                let digest = canonical_json_digest(&prior_desired).ok()?;
                let unchanged = *prior_desired == node.desired
                    && digest == node.desired_digest
                    && evaluated
                        .prepared
                        .get(addr)
                        .is_none_or(|p| p.desired == *prior_desired && p.desired_digest == digest);
                if !unchanged {
                    prior_policies.insert(addr.clone(), (prior_desired.into_owned(), digest));
                }
            }
        }
        let empty = BTreeMap::new();
        let digest_eq = |policies: &BTreeMap<_, _>| -> Result<bool, EngineError> {
            evaluated
                .digest_for(
                    original,
                    branch_plan,
                    graph.nodes(),
                    Some(PriorView {
                        stack_branch: prior_branch.as_deref(),
                        policies,
                    }),
                )
                .map(|d| d == *expected)
        };
        // A recovery plan computed after `PendingCreate` when the live branch already existed
        // carries verified post-create `gamja:BranchId`s while transitioning to `Owned`.
        let is_pending = matches!(self.before, Some(StackBranchBinding::PendingCreate { .. }));
        Some(match digest_eq(&prior_policies) {
            Ok(false) if is_pending && !prior_policies.is_empty() => digest_eq(&empty),
            other => other,
        })
    }
}

/// Branch plan binding and optional proved creation transition for [`apply_with_branch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BranchApplyContext {
    pub plan: BranchPlanContext,
    pub transition: Option<OwnedBranchTransition>,
}

/// Settle previously authorized, receipt-backed deletions under the current lease.
/// Plan all new changes and dependency constraints before dispatching them.
pub async fn apply<S: StackStatePort + ?Sized>(
    target: &StackTarget,
    graph: &ResourceGraph,
    state: &S,
    drivers: &DriverRegistry,
    opts: &ApplyOptions,
) -> Result<ApplyReport, EngineError> {
    apply_with_branch(target, graph, state, drivers, opts, None).await
}

/// Reconciles a branch target while validating an optional proved branch-creation transition.
pub async fn apply_with_branch<S: StackStatePort + ?Sized>(
    target: &StackTarget,
    graph: &ResourceGraph,
    state: &S,
    drivers: &DriverRegistry,
    opts: &ApplyOptions,
    branch: Option<&BranchApplyContext>,
) -> Result<ApplyReport, EngineError> {
    let initial_lease = state
        .acquire_lease(
            target,
            &opts.holder,
            super::LeaseIntent::Apply,
            opts.lease_ttl,
        )
        .await?;
    let lease_slot = Mutex::new(initial_lease);
    let ctx = ExecContext {
        target,
        state,
        drivers,
        lease_slot: &lease_slot,
    };
    let body = apply_under_lease(ctx, graph, opts, branch);
    let renew = async {
        loop {
            tokio::time::sleep(opts.lease_renew_interval).await;
            let current = ctx.lease();
            match state.renew_lease(target, &current, opts.lease_ttl).await {
                Ok(updated) => {
                    *lease_slot.lock() = updated;
                }
                Err(err) => return EngineError::from(err),
            }
        }
    };
    // A ready renewal failure wins. Remote effects are additionally fenced at their
    // authoritative commit; dropping an in-flight future alone is not a mutation fence.
    let outcome = tokio::select! {
        biased;
        err = renew => Err(err),
        res = body => res,
    };
    let _ = state.release_lease(target, &ctx.lease()).await;
    outcome
}

enum AttemptOutcome {
    Done(ApplyReport),
    Conflict {
        addr: ResourceAddr,
        applied: Vec<AppliedChange>,
        resumed_pending: usize,
    },
}

async fn apply_under_lease<S: StackStatePort + ?Sized>(
    ctx: ExecContext<'_, S>,
    graph: &ResourceGraph,
    opts: &ApplyOptions,
    branch: Option<&BranchApplyContext>,
) -> Result<ApplyReport, EngineError> {
    match apply_attempt(ctx, graph, opts, branch, None).await? {
        AttemptOutcome::Done(report) => Ok(report),
        AttemptOutcome::Conflict {
            addr,
            mut applied,
            resumed_pending,
        } => match apply_attempt(ctx, graph, opts, branch, Some(&addr)).await? {
            AttemptOutcome::Done(mut fresh) => {
                applied.append(&mut fresh.applied);
                fresh.applied = applied;
                fresh.resumed_pending += resumed_pending;
                Ok(fresh)
            }
            AttemptOutcome::Conflict { addr, .. } => Err(EngineError::Driver {
                addr,
                source: super::DriverError::Conflict,
            }),
        },
    }
}

async fn apply_attempt<S: StackStatePort + ?Sized>(
    ctx: ExecContext<'_, S>,
    graph: &ResourceGraph,
    opts: &ApplyOptions,
    branch: Option<&BranchApplyContext>,
    conflict: Option<&ResourceAddr>,
) -> Result<AttemptOutcome, EngineError> {
    let concurrency = opts.concurrency.max(1);
    let mut original = ctx.state.load(ctx.target).await?;
    // A journaled, possibly partially reclaimed delete is irrevocable. Only
    // replay of its exact intent can settle it, even if the name is reused.
    let mut settled = Vec::new();
    for pending in original.pending().values() {
        if pending.op == super::PendingOp::Create
            && ctx
                .drivers
                .get(pending.addr.kind)?
                .commit_create_before_observation()
        {
            if opts.expected_plan_digest.is_some() {
                return Err(EngineError::ApplyRequired(pending.addr.clone()));
            }
            let names =
                std::cell::LazyCell::new(|| super::state::binding_names(original.inventory()));
            let entry =
                super::resume::resolve_one(pending, &original, ctx.drivers, Some(&ctx), &names)
                    .await?;
            ctx.journal(entry.clone()).await?;
            settled.push(entry);
        } else if let super::PendingOp::Delete { id } = &pending.op {
            let driver = ctx.drivers.get(pending.addr.kind)?;
            if !driver.replay_pending_delete() {
                continue;
            }
            if opts.expected_plan_digest.is_some() {
                return Err(EngineError::ApplyRequired(pending.addr.clone()));
            }
            ctx.checkpoint().await?;
            driver
                .delete(&pending.node(), id, Some(&pending.operation_id), &ctx)
                .await
                .map_err(|source| EngineError::Driver {
                    addr: pending.addr.clone(),
                    source,
                })?;
            let entry = super::JournalEntry::Removed {
                addr: pending.addr.clone(),
            };
            ctx.journal(entry.clone()).await?;
            settled.push(entry);
        }
    }
    let resumed = settled.len();
    for entry in settled {
        original.apply_journal(entry)?;
    }
    let branch_plan = branch.map(|b| &b.plan);
    let evaluated = plan_with_record(
        graph,
        &original,
        ctx.drivers,
        concurrency,
        Some(&ctx),
        branch_plan,
    )
    .await?;

    if let Some(expected) = &opts.expected_plan_digest
        && *expected != evaluated.plan.plan_digest
    {
        let matches_transition = branch
            .and_then(|b| b.transition.as_ref())
            .and_then(|t| {
                t.prior_digest_matches(&evaluated, &original, graph, branch_plan, expected)
            })
            .transpose()?
            .unwrap_or(false);
        if !matches_transition {
            return Err(EngineError::PlanStale {
                expected: expected.clone(),
                actual: evaluated.plan.plan_digest,
            });
        }
    }
    // A rest pattern keeps unnamed fields, above all observations, alive until this function returns.
    let EvaluatedPlan {
        prepared,
        observations,
        plan,
        record,
        recovery,
        existing,
        detach,
        cleanup,
    } = evaluated;
    drop(observations);
    // Take only the used fields and free the rest of the plan.
    let (plan_digest, changes, errors) = {
        let p = plan;
        (p.plan_digest, p.changes, p.errors)
    };
    let record = match record {
        Cow::Owned(projected) => {
            drop(original);
            projected
        }
        Cow::Borrowed(_) => original,
    };
    if !errors.is_empty() {
        return Err(EngineError::PlanErrors(errors));
    }
    for (addr, node) in &prepared {
        if graph
            .nodes()
            .get(addr)
            .is_some_and(|base| node.deps != base.deps)
        {
            return Err(
                StateError::Storage(format!("prepared node {addr} modified dependencies")).into(),
            );
        }
    }

    if let Some(addr) = conflict
        && !changes.iter().any(|c| {
            &c.addr == addr
                && matches!(
                    c.action,
                    super::ChangeAction::Adopt | super::ChangeAction::NoOp
                )
        })
    {
        return Err(EngineError::Driver {
            addr: addr.clone(),
            source: super::DriverError::Conflict,
        });
    }
    // A registry with a single publication lane already serializes writes.
    // Keep its waiters in the wave queue so failure stops them before journaling.
    let concurrency = if ctx.state.publication_lock().is_some() {
        1
    } else {
        concurrency
    };
    let mut report = ApplyReport {
        generation: record.generation,
        plan_digest,
        applied: Vec::new(),
        failed: None,
        resumed_pending: resumed + recovery.len(),
    };
    for entry in recovery {
        ctx.journal(entry).await?;
    }

    // Phase 0: detach the validated old dependency closure, including eligible retiring
    // identities. The plan already declares each kept detached current resource as Replace,
    // and each removed one as Delete.
    let mut detached: Vec<_> = detach
        .iter()
        .flatten()
        .filter(|task| task.prune.is_some())
        .filter_map(|task| graph.nodes().get_key_value(&task.addr).map(|(k, _)| k))
        .collect();
    detached.sort_unstable();
    detached.dedup();
    for wave in detach {
        let failed = run_wave(
            wave,
            concurrency,
            |task| execute_cleanup(ctx, task),
            |change| report.applied.push(change),
        )
        .await?;
        if failed.is_some() {
            report.failed = failed;
            return Ok(AttemptOutcome::Done(report));
        }
    }

    // Phase 1: reconcile desired levels. Keep each completed identity only while
    // unconsumed dependents remain, skipping sinks and moving the final use.
    let mut actions: BTreeMap<_, _> = changes
        .into_iter()
        .map(|c| (c.addr, (c.action, c.fields)))
        .collect();
    let mut bound: BTreeMap<&ResourceAddr, (PhysicalId, usize)> = BTreeMap::new();
    let mut metadata_synced = false;
    let mut dep_counts = graph.dependent_counts();
    for level in graph.levels() {
        let (level_counts, rest) = dep_counts.split_at(level.len());
        dep_counts = rest;
        let mut inputs = Vec::with_capacity(level.len());
        for (addr, &remaining) in level.iter().zip(level_counts) {
            let node = prepared.get(addr).unwrap_or(&graph.nodes()[addr]);
            let mut bindings = Vec::with_capacity(node.deps.len());
            for dep in &node.deps {
                let Entry::Occupied(mut entry) = bound.entry(dep) else {
                    return Err(
                        StateError::Storage(format!("missing completed dependency {dep}")).into(),
                    );
                };
                let id = if entry.get().1 == 1 {
                    entry.remove().0
                } else {
                    entry.get_mut().1 -= 1;
                    entry.get().0.clone()
                };
                bindings.push(DependencyBinding {
                    addr: dep.clone(),
                    id,
                });
            }
            let (action, fields) = actions
                .remove(addr)
                .ok_or_else(|| StateError::Storage(format!("missing planned action for {addr}")))?;
            inputs.push((
                addr,
                remaining,
                NodeExecInput {
                    ctx,
                    node,
                    action,
                    existing: existing.get(addr),
                    inventory: record.inventory().get(addr),
                    diff: FieldDiff {
                        changes: std::sync::Arc::unwrap_or_clone(fields),
                    },
                    bindings,
                    detached: detached.binary_search(&addr).is_ok(),
                },
            ));
        }
        let applied_before_wave = report.applied.len();
        let wave = run_wave(
            inputs,
            concurrency,
            |(addr, remaining, input)| async move {
                Ok(execute_node_change(input)
                    .await?
                    .map(|result| (addr, remaining, result)))
            },
            |(addr, remaining, success)| {
                if remaining > 0 {
                    bound.insert(addr, (success.id, remaining));
                }
                if let Some(change) = success.applied {
                    report.applied.push(change);
                }
                metadata_synced |= success.metadata_synced;
            },
        )
        .await;
        // Only a conflicting publication gets one fresh plan. A failed read,
        // including a receipt lookup, must never trigger a second attempt.
        let failed = match wave {
            Err(EngineError::Driver {
                addr,
                source: super::DriverError::Conflict,
            }) if conflict.is_none() => {
                // Undo current-wave entries so the retry prefix holds only completed waves.
                report.applied.truncate(applied_before_wave);
                return Ok(AttemptOutcome::Conflict {
                    addr,
                    applied: report.applied,
                    resumed_pending: report.resumed_pending,
                });
            }
            other => other?,
        };
        if failed.is_some() {
            report.failed = failed;
            return Ok(AttemptOutcome::Done(report));
        }
    }

    // Phase 2: prune removed nodes and retire superseded identities in one reverse
    // physical-dependency order. A failed or interrupted wave leaves retirement durable.
    let (generation, spec_changed) = (
        record.generation,
        record.spec_digest != *graph.spec_digest(),
    );
    // Cleanup, commit, and finalize need only generation and spec_changed.
    drop(bound);
    drop((prepared, existing, detached, actions, record));
    for wave in cleanup {
        let failed = run_wave(
            wave,
            concurrency,
            |task| execute_cleanup(ctx, task),
            |change| report.applied.push(change),
        )
        .await?;
        if failed.is_some() {
            report.failed = failed;
            return Ok(AttemptOutcome::Done(report));
        }
    }

    if !report.applied.is_empty()
        || report.resumed_pending > 0
        || metadata_synced
        || generation == 0
        || spec_changed
    {
        let committed = ctx
            .state
            .commit(
                ctx.target,
                &ctx.lease(),
                generation.saturating_add(1),
                graph.spec_digest(),
            )
            .await?;
        report.generation = committed.generation;
    } else {
        ctx.state
            .finalize_unchanged(ctx.target, &ctx.lease(), generation, graph.spec_digest())
            .await?;
    }
    Ok(AttemptOutcome::Done(report))
}

async fn execute_cleanup<S: StackStatePort + ?Sized>(
    ctx: ExecContext<'_, S>,
    task: Cleanup,
) -> Result<Result<AppliedChange, FailedChange>, EngineError> {
    match task.prune {
        Some(action) => execute_prune_item(ctx, task.addr, action, task.item).await,
        None => execute_retirement(ctx, task.addr, task.item).await,
    }
}

/// Stop scheduling on the first failure, but drain every already-dispatched task.
/// An empty active set terminates the wave even if unstarted queue items remain.
async fn run_wave<I, T, F, Fut, C>(
    work: impl IntoIterator<Item = I>,
    concurrency: usize,
    mut execute: F,
    mut on_success: C,
) -> Result<Option<FailedChange>, EngineError>
where
    F: FnMut(I) -> Fut,
    Fut: Future<Output = Result<Result<T, FailedChange>, EngineError>>,
    C: FnMut(T),
{
    let mut queue = work.into_iter();
    let mut active = FuturesUnordered::new();
    let mut first_failure = None;
    let mut first_fatal = None;
    let mut conflict = None;
    loop {
        while first_failure.is_none()
            && conflict.is_none()
            && first_fatal.is_none()
            && active.len() < concurrency
            && let Some(item) = queue.next()
        {
            active.push(execute(item));
        }
        let Some(result) = active.next().await else {
            break;
        };
        match result {
            Ok(Ok(success)) => on_success(success),
            Ok(Err(failed)) => {
                first_failure.get_or_insert(failed);
            }
            Err(
                err @ EngineError::Driver {
                    source: super::DriverError::Conflict,
                    ..
                },
            ) => {
                conflict.get_or_insert(err);
            }
            Err(fatal) => {
                first_fatal.get_or_insert(fatal);
            }
        }
    }
    if first_fatal.is_none()
        && first_failure.is_none()
        && let Some(error) = conflict
    {
        return Err(error);
    }
    if let Some(error) = first_fatal {
        return Err(error);
    }
    Ok(first_failure)
}
