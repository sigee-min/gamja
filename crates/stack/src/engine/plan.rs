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
    Change, ChangeAction, Digest, DriftReport, Live, PLAN_FORMAT_V1, PhysicalId, Plan, PlanOptions,
    ResourceAddr,
};
use classify::{classify, validate_unique_ownership};
use cleanup::{cleanup_waves, validate_detach};
use observe::{observe_initial, verify_retained_bindings};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

pub(crate) struct EvaluatedPlan {
    pub(crate) prepared: BTreeMap<ResourceAddr, super::ResourceNode>,
    pub(crate) plan: Plan,
    pub(crate) record: DeploymentRecord,
    pub(crate) recovery: Vec<JournalEntry>,
    pub(crate) existing: BTreeMap<ResourceAddr, InventoryItem>,
    pub(crate) detach: Vec<Vec<Cleanup>>,
    pub(crate) cleanup: Vec<Vec<Cleanup>>,
}

type CleanupDigestKey<'a> = (&'a ResourceAddr, &'a PhysicalId, Option<ChangeAction>);

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PlanDigestInput<'a> {
    original: &'a DeploymentRecord,
    recovered: &'a DeploymentRecord,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    prepared: Vec<&'a super::ResourceNode>,
    observations: Vec<(&'a ResourceAddr, &'a Live)>,
    changes: &'a [Change],
    errors: &'a [PlanError],
    detach: &'a [Vec<ResourceAddr>],
    detach_tasks: Vec<Vec<CleanupDigestKey<'a>>>,
    cleanup_tasks: Vec<Vec<CleanupDigestKey<'a>>>,
    spec_digest: &'a Digest,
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
        return leased_plan(target, graph, state.clone(), drivers, opts).await;
    }
    Ok(
        plan_with_record(graph, &record, drivers, opts.concurrency, None)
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

pub(crate) async fn plan_with_record(
    graph: &ResourceGraph,
    original: &DeploymentRecord,
    drivers: &DriverRegistry,
    concurrency: usize,
    fence: Option<&dyn super::MutationFence>,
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

    let plan_digest = canonical_json_digest(&PlanDigestInput {
        original,
        recovered: &record,
        prepared: observed.prepared.values().collect(),
        observations: observed.observations.iter().collect(),
        changes: &changes,
        errors: &errors,
        detach: &detach,
        detach_tasks: digest_keys(&detach_waves),
        cleanup_tasks: digest_keys(&cleanup),
        spec_digest: graph.spec_digest(),
    })?;
    let plan = Plan {
        format: PLAN_FORMAT_V1.to_owned(),
        base_generation: record.generation,
        spec_digest: graph.spec_digest().clone(),
        plan_digest,
        changes,
        errors,
        detach,
        retire: record.retiring().values().cloned().collect(),
        recovery_entries: recovery.entries.len(),
    };
    Ok(EvaluatedPlan {
        prepared: observed.prepared,
        plan,
        record,
        recovery: recovery.entries,
        existing: observed.existing,
        detach: detach_waves,
        cleanup,
    })
}

fn digest_keys(waves: &[Vec<Cleanup>]) -> Vec<Vec<CleanupDigestKey<'_>>> {
    waves
        .iter()
        .map(|wave| {
            wave.iter()
                .map(|task| (&task.addr, &task.item.id, task.prune))
                .collect()
        })
        .collect()
}

// Own acquisition and release in the same task. Dropping the caller closes
// the channel even during acquisition or while a gateway read is pending.
async fn leased_plan<S: StackStatePort + Clone + 'static>(
    target: &StackTarget,
    graph: &ResourceGraph,
    state: S,
    drivers: &DriverRegistry,
    opts: &PlanOptions,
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
        let evaluated =
            plan_with_record(graph, &record, drivers, opts.concurrency, Some(&ctx)).await?;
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
