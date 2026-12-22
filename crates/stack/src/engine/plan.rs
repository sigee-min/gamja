//! Read-only planning, pending-aware validation and drift detection.

mod classify;
mod cleanup;
mod observe;

pub(crate) use cleanup::Cleanup;

use crate::engine::digest::canonical_json_digest;
use crate::engine::driver::DriverRegistry;
use crate::engine::error::{EngineError, PlanError};
use crate::engine::graph::{ResourceGraph, old_dependency_edges};
use crate::engine::resume::project_pending;
use crate::engine::state::{
    DeploymentRecord, InventoryItem, JournalEntry, StackStatePort, StackTarget,
};
use crate::engine::types::{
    Change, ChangeAction, Digest, DriftReport, Live, PLAN_FORMAT_V1, Plan, PlanOptions,
    ResourceAddr,
};
use classify::{classify, validate_unique_ownership};
use cleanup::{cleanup_waves, validate_detach};
use observe::{observe_initial, verify_retained_bindings};
use serde::{Serialize, Serializer};
use std::collections::{BTreeMap, BTreeSet};

pub(crate) struct EvaluatedPlan {
    pub(crate) prepared: BTreeMap<ResourceAddr, super::ResourceNode>,
    pub(crate) observations: BTreeMap<ResourceAddr, Live>,
    pub(crate) plan: Plan,
    pub(crate) record: DeploymentRecord,
    pub(crate) recovery: Vec<JournalEntry>,
    pub(crate) existing: BTreeMap<ResourceAddr, InventoryItem>,
    pub(crate) detach: Vec<Vec<Cleanup>>,
    pub(crate) cleanup: Vec<Vec<Cleanup>>,
}

/// Canonical branch target context bound into [`PlanDigestInput`] for branch plans.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BranchPlanContext {
    pub target: StackTarget,
    pub main_generation: u64,
    pub members: Vec<contracts::branch_stack::MemberSpec>,
}

pub(crate) type DigestOverride<'a, 'd> = dyn Fn(&ResourceAddr) -> Option<&'d Digest> + 'a;

pub(crate) struct BranchNodes<'a, 'd> {
    pub(crate) nodes: &'a BTreeMap<ResourceAddr, super::ResourceNode>,
    pub(crate) override_digest: Option<&'a DigestOverride<'a, 'd>>,
}

impl Serialize for BranchNodes<'_, '_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.nodes.iter().map(|(addr, node)| {
            let digest = self
                .override_digest
                .and_then(|f| f(addr))
                .unwrap_or(&node.desired_digest);
            (addr, digest)
        }))
    }
}

fn ser_values<K, V: Serialize, S: Serializer>(
    map: &BTreeMap<K, V>,
    s: S,
) -> Result<S::Ok, S::Error> {
    s.collect_seq(map.values())
}

fn ser_entries<K: Serialize, V: Serialize, S: Serializer>(
    map: &BTreeMap<K, V>,
    s: S,
) -> Result<S::Ok, S::Error> {
    s.collect_seq(map.iter())
}

fn ser_cleanup_waves<S: Serializer>(waves: &[Vec<Cleanup>], s: S) -> Result<S::Ok, S::Error> {
    struct Wave<'a>(&'a [Cleanup]);
    impl Serialize for Wave<'_> {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.collect_seq(self.0.iter().map(|t| (&t.addr, &t.item.id, t.prune)))
        }
    }
    s.collect_seq(waves.iter().map(|w| Wave(w)))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PlanDigestInput<'a, 'd> {
    original: &'a DeploymentRecord,
    recovered: &'a DeploymentRecord,
    #[serde(
        skip_serializing_if = "BTreeMap::is_empty",
        serialize_with = "ser_values"
    )]
    prepared: &'a BTreeMap<ResourceAddr, super::ResourceNode>,
    #[serde(serialize_with = "ser_entries")]
    observations: &'a BTreeMap<ResourceAddr, Live>,
    changes: &'a [Change],
    errors: &'a [PlanError],
    detach: &'a [Vec<ResourceAddr>],
    #[serde(serialize_with = "ser_cleanup_waves")]
    detach_tasks: &'a [Vec<Cleanup>],
    #[serde(serialize_with = "ser_cleanup_waves")]
    cleanup_tasks: &'a [Vec<Cleanup>],
    spec_digest: &'a Digest,
    #[serde(skip_serializing_if = "Option::is_none")]
    branch: Option<&'a BranchPlanContext>,
    #[serde(skip_serializing_if = "Option::is_none")]
    branch_nodes: Option<BranchNodes<'a, 'd>>,
}

impl EvaluatedPlan {
    pub(crate) fn digest_for<'a, 'd>(
        &self,
        original: &DeploymentRecord,
        recovered: &DeploymentRecord,
        prepared: &BTreeMap<ResourceAddr, super::ResourceNode>,
        changes: &[Change],
        branch: Option<&BranchPlanContext>,
        branch_nodes: Option<BranchNodes<'a, 'd>>,
    ) -> Result<Digest, EngineError> {
        canonical_json_digest(&PlanDigestInput {
            original,
            recovered,
            prepared,
            observations: &self.observations,
            changes,
            errors: &self.plan.errors,
            detach: &self.plan.detach,
            detach_tasks: &self.detach,
            cleanup_tasks: &self.cleanup,
            spec_digest: &self.plan.spec_digest,
            branch,
            branch_nodes: branch.and(branch_nodes).filter(|bn| !bn.nodes.is_empty()),
        })
    }
}

/// Computes a deterministic reconcile plan. Signed reads coordinate a lease
/// without publishing resources, journal entries or inventory.
pub async fn plan<S: StackStatePort + Clone + 'static>(
    target: &StackTarget,
    graph: &ResourceGraph,
    state: &S,
    drivers: &DriverRegistry,
    opts: &PlanOptions,
) -> Result<Plan, EngineError> {
    plan_with_branch(target, graph, state, drivers, opts, None).await
}

/// Computes a deterministic reconcile plan bound to an optional [`BranchPlanContext`].
pub async fn plan_with_branch<S: StackStatePort + Clone + 'static>(
    target: &StackTarget,
    graph: &ResourceGraph,
    state: &S,
    drivers: &DriverRegistry,
    opts: &PlanOptions,
    branch: Option<&BranchPlanContext>,
) -> Result<Plan, EngineError> {
    let record = state.load(target).await?;
    for pending in record.pending().values() {
        if pending.op == super::PendingOp::Create
            && drivers
                .get(pending.addr.kind)?
                .commit_create_before_observation()
        {
            return Err(EngineError::ApplyRequired(pending.addr.clone()));
        }
    }
    if graph
        .nodes()
        .keys()
        .chain(record.inventory().keys())
        .chain(record.retiring().keys().map(|(addr, _)| addr))
        .chain(record.pending().keys())
        .any(|addr| {
            drivers
                .get(addr.kind)
                .is_ok_and(|d| d.observation_requires_lease())
        })
    {
        return leased_plan(target, graph, state.clone(), drivers, opts, branch).await;
    }
    Ok(
        plan_with_record(graph, &record, drivers, opts.concurrency, None, branch)
            .await?
            .plan,
    )
}

pub async fn drift<S: StackStatePort + Clone + 'static>(
    target: &StackTarget,
    graph: &ResourceGraph,
    state: &S,
    drivers: &DriverRegistry,
    opts: &PlanOptions,
) -> Result<DriftReport, EngineError> {
    let plan = plan(target, graph, state, drivers, opts).await?;
    Ok(DriftReport::from_plan(plan))
}

pub(crate) async fn plan_with_record(
    graph: &ResourceGraph,
    original: &DeploymentRecord,
    drivers: &DriverRegistry,
    concurrency: usize,
    fence: Option<&dyn super::MutationFence>,
    branch: Option<&BranchPlanContext>,
) -> Result<EvaluatedPlan, EngineError> {
    let recovery = project_pending(original, drivers, fence).await?;
    let record = recovery.record;
    let mut errors = Vec::new();
    let mut observed =
        observe_initial(graph, &record, drivers, fence, concurrency, &mut errors).await?;

    validate_unique_ownership(graph, &record, &observed.existing, &mut errors);
    let mut changes = classify(
        graph,
        &record,
        &observed.existing,
        &observed.observations,
        drivers,
        &mut errors,
    )?;

    let verify_retained = !record.retiring().is_empty()
        || changes
            .values()
            .any(|change| change.action == ChangeAction::Replace);
    if verify_retained {
        verify_retained_bindings(graph, &record, drivers, fence, concurrency, &mut observed)
            .await?;
    }

    let old_edges = old_dependency_edges(
        &observed.existing,
        record.retiring().values(),
        &observed.observations,
    );
    let detach_waves = validate_detach(
        graph,
        &record,
        &observed.existing,
        &old_edges,
        &mut changes,
        drivers,
        &mut errors,
    )?;
    let cleanup = cleanup_waves(
        &record,
        &observed.existing,
        &changes,
        &detach_waves,
        drivers,
        &mut errors,
    )?;

    let detach: Vec<Vec<ResourceAddr>> = detach_waves
        .iter()
        .map(|wave| {
            wave.iter()
                .map(|task| task.addr.clone())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect()
        })
        .collect();
    let changes: Vec<_> = changes.into_values().collect();
    errors.sort_by(|a, b| {
        a.addr()
            .cmp(b.addr())
            .then_with(|| a.to_string().cmp(&b.to_string()))
    });
    errors.dedup();

    let plan = Plan {
        format: PLAN_FORMAT_V1.to_owned(),
        base_generation: record.generation,
        spec_digest: graph.spec_digest().clone(),
        plan_digest: Digest::default(),
        changes,
        errors,
        detach,
        retire: record.retiring().values().cloned().collect(),
        recovery_entries: recovery.entries.len(),
    };
    let mut evaluated = EvaluatedPlan {
        prepared: observed.prepared,
        observations: observed.observations,
        plan,
        record,
        recovery: recovery.entries,
        existing: observed.existing,
        detach: detach_waves,
        cleanup,
    };
    evaluated.plan.plan_digest = evaluated.digest_for(
        original,
        &evaluated.record,
        &evaluated.prepared,
        &evaluated.plan.changes,
        branch,
        branch.map(|_| BranchNodes {
            nodes: graph.nodes(),
            override_digest: None,
        }),
    )?;
    Ok(evaluated)
}

// Own acquisition and release in the same task. Dropping the caller closes
// the channel even during acquisition or while a gateway read is pending.
async fn leased_plan<S: StackStatePort + Clone + 'static>(
    target: &StackTarget,
    graph: &ResourceGraph,
    state: S,
    drivers: &DriverRegistry,
    opts: &PlanOptions,
    branch: Option<&BranchPlanContext>,
) -> Result<Plan, EngineError> {
    use super::{MutationFence, execute::ExecContext};
    let (ready, lease) = tokio::sync::oneshot::channel();
    let (finish, done) = tokio::sync::oneshot::channel::<()>();
    let owner = state.clone();
    let key = target.clone();
    let release = tokio::spawn(async move {
        let lease = owner
            .acquire_lease(
                &key,
                "stack-plan",
                super::LeaseIntent::Observe,
                super::DEFAULT_LEASE_TTL,
            )
            .await?;
        if ready.send(lease.clone()).is_ok() {
            let _ = done.await;
        }
        owner.release_lease(&key, &lease).await
    });
    let result = async {
        let lease = lease
            .await
            .map_err(|_| super::StateError::Storage("observation lease unavailable".into()))?;
        let ctx = ExecContext {
            target,
            state: &state,
            drivers,
            lease_slot: &parking_lot::Mutex::new(lease),
        };
        let record = state.load(target).await?;
        let evaluated = plan_with_record(
            graph,
            &record,
            drivers,
            opts.concurrency,
            Some(&ctx),
            branch,
        )
        .await?;
        ctx.checkpoint().await?;
        Ok(evaluated.plan)
    }
    .await;
    drop(finish);
    release
        .await
        .map_err(|_| super::StateError::Storage("observation lease task failed".into()))??;
    result
}
