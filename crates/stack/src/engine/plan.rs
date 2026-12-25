//! Read-only planning, pending-aware validation and drift detection.

mod classify;
mod cleanup;
mod observe;

pub(crate) use cleanup::Cleanup;

use crate::engine::digest::canonical_json_digest;
use crate::engine::driver::DriverRegistry;
use crate::engine::error::{EngineError, PlanError};
use crate::engine::graph::ResourceGraph;
use crate::engine::resume::project_pending;
use crate::engine::state::{
    DeploymentRecord, InventoryItem, JournalEntry, StackBranchBinding, StackStatePort, StackTarget,
};
use crate::engine::types::{
    Change, ChangeAction, Digest, DriftReport, FieldChange, Live, PLAN_FORMAT_V1, Plan,
    PlanOptions, ResourceAddr,
};
use classify::{classify, validate_unique_ownership};
use cleanup::{cleanup_waves, validate_detach};
use observe::{observe_initial, verify_retained_bindings};
use serde::{Serialize, Serializer};
use serde_json::Value;
use std::borrow::Cow;
use std::collections::BTreeMap;

pub(crate) struct EvaluatedPlan<'a> {
    pub(crate) prepared: BTreeMap<ResourceAddr, super::ResourceNode>,
    pub(crate) observations: BTreeMap<ResourceAddr, Live>,
    pub(crate) plan: Plan,
    pub(crate) record: Cow<'a, DeploymentRecord>,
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

pub(crate) struct PriorView<'a> {
    pub(crate) stack_branch: Option<&'a StackBranchBinding>,
    pub(crate) policies: &'a BTreeMap<ResourceAddr, (Value, Digest)>,
}

struct PriorPrepared<'a> {
    prepared: &'a BTreeMap<ResourceAddr, super::ResourceNode>,
    policies: Option<&'a BTreeMap<ResourceAddr, (Value, Digest)>>,
}

impl PriorPrepared<'_> {
    fn is_empty(&self) -> bool {
        self.prepared.is_empty()
    }
}

impl Serialize for PriorPrepared<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.prepared.iter().map(|(addr, node)| {
            let Some((desired, digest)) = self.policies.and_then(|m| m.get(addr)) else {
                return Cow::Borrowed(node);
            };
            let mut patched = node.clone();
            patched.desired.clone_from(desired);
            patched.desired_digest.clone_from(digest);
            Cow::Owned(patched)
        }))
    }
}

struct PriorChanges<'a> {
    changes: &'a [Change],
    nodes: &'a BTreeMap<ResourceAddr, super::ResourceNode>,
    policies: Option<&'a BTreeMap<ResourceAddr, (Value, Digest)>>,
}

impl Serialize for PriorChanges<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.changes.iter().map(|ch| {
            let Some((desired, _)) = self.policies.and_then(|m| m.get(&ch.addr)) else {
                return Cow::Borrowed(ch);
            };
            let Some(live) = self.nodes.get(&ch.addr).map(|n| &n.desired) else {
                return Cow::Borrowed(ch);
            };
            let hit = |f: &FieldChange| {
                f.path.strip_prefix("/iam/policies/") == Some(ch.addr.logical.as_str())
                    && f.after == *live
            };
            if !ch.fields.iter().any(hit) {
                return Cow::Borrowed(ch);
            }
            let mut fields = ch.fields.to_vec();
            for f in fields.iter_mut().filter(|f| hit(f)) {
                f.after.clone_from(desired);
            }
            let mut patched = ch.clone();
            patched.fields = std::sync::Arc::new(fields);
            Cow::Owned(patched)
        }))
    }
}

struct BranchNodes<'a> {
    nodes: &'a BTreeMap<ResourceAddr, super::ResourceNode>,
    policies: Option<&'a BTreeMap<ResourceAddr, (Value, Digest)>>,
}

impl Serialize for BranchNodes<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.nodes.iter().map(|(addr, node)| {
            let digest = self
                .policies
                .and_then(|p| p.get(addr))
                .map_or(&node.desired_digest, |(_, d)| d);
            (addr, digest)
        }))
    }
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
struct PlanDigestInput<'a, R: Serialize> {
    original: R,
    recovered: R,
    #[serde(skip_serializing_if = "PriorPrepared::is_empty")]
    prepared: PriorPrepared<'a>,
    #[serde(serialize_with = "ser_entries")]
    observations: &'a BTreeMap<ResourceAddr, Live>,
    changes: PriorChanges<'a>,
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
    branch_nodes: Option<BranchNodes<'a>>,
}

impl EvaluatedPlan<'_> {
    pub(crate) fn digest_for(
        &self,
        original: &DeploymentRecord,
        branch: Option<&BranchPlanContext>,
        nodes: &BTreeMap<ResourceAddr, super::ResourceNode>,
        prior: Option<PriorView<'_>>,
    ) -> Result<Digest, EngineError> {
        let (orig_sb, rec_sb, policies) = match prior {
            Some(p) => (
                p.stack_branch,
                p.stack_branch,
                Some(p.policies).filter(|m| !m.is_empty()),
            ),
            None => (original.stack_branch(), self.record.stack_branch(), None),
        };
        canonical_json_digest(&PlanDigestInput {
            original: original.view_with_branch(orig_sb),
            recovered: self.record.view_with_branch(rec_sb),
            prepared: PriorPrepared {
                prepared: &self.prepared,
                policies,
            },
            observations: &self.observations,
            changes: PriorChanges {
                changes: &self.plan.changes,
                nodes,
                policies,
            },
            errors: &self.plan.errors,
            detach: &self.plan.detach,
            detach_tasks: &self.detach,
            cleanup_tasks: &self.cleanup,
            spec_digest: &self.plan.spec_digest,
            branch,
            branch_nodes: branch
                .filter(|_| !nodes.is_empty())
                .map(|_| BranchNodes { nodes, policies }),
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

pub(crate) async fn plan_with_record<'a>(
    graph: &ResourceGraph,
    original: &'a DeploymentRecord,
    drivers: &DriverRegistry,
    concurrency: usize,
    fence: Option<&dyn super::MutationFence>,
    branch: Option<&BranchPlanContext>,
) -> Result<EvaluatedPlan<'a>, EngineError> {
    check_preservation(graph, original)?;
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

    let detach_waves = validate_detach(
        graph,
        &record,
        &observed.existing,
        &observed.observations,
        &mut changes,
        drivers,
        &mut errors,
    )?;
    let mut cleanup = cleanup_waves(
        &record,
        &observed.existing,
        &changes,
        &detach_waves,
        drivers,
        &mut errors,
    )?;

    let mut retained_indexes = Vec::new();
    let mut retries = 0;
    for task in cleanup
        .iter_mut()
        .flatten()
        .filter(|t| t.addr.kind == super::ResourceKind::AutoIndex)
    {
        let invalid = || EngineError::Driver {
            addr: task.addr.clone(),
            source: super::DriverError::Conflict,
        };
        let evidence = &task.item.context;
        let bucket = &task.item.physical;
        let table = evidence["targetTable"].as_str().ok_or_else(invalid)?;
        if !matches!(task.item.bindings.as_slice(), [b] if b.addr == ResourceAddr::new(super::ResourceKind::Bucket, &task.addr.logical) && b.id == task.item.id)
        {
            return Err(invalid());
        }
        if let Some(p) = record.pending().get(&task.addr)
            && matches!(&p.op, super::PendingOp::DisableRetain{id} if id == &task.item.id)
        {
            let prior = &p.desired["publication"];
            if p.physical != *bucket
                || p.bindings != task.item.bindings
                || [
                    "bucket",
                    "bucketGeneration",
                    "incarnation",
                    "targetTable",
                    "generation",
                ]
                .iter()
                .any(|key| prior[*key] != evidence[*key])
            {
                return Err(invalid());
            }
            task.pending = Some(p.clone());
            retries += 1;
        }
        retained_indexes.push(super::RetainedIndex {
            bucket: bucket.clone(),
            index: contracts::auto_rag::bucket_auto_index_policy_id(bucket.as_str())
                .map_err(|_| invalid())?,
            table: table.into(),
        });
    }
    if retries != record.pending().len() {
        return Err(super::StateError::Storage(
            "Unresolved Auto-Index retirement. Retry the original plan.".into(),
        )
        .into());
    }
    let detach: Vec<Vec<ResourceAddr>> = detach_waves
        .iter()
        .map(|wave| {
            let mut addrs: Vec<&ResourceAddr> = wave.iter().map(|task| &task.addr).collect();
            addrs.sort_unstable();
            addrs.dedup();
            addrs.into_iter().cloned().collect()
        })
        .collect();
    let changes: Vec<_> = changes.into_values().collect();
    // Display only breaks address ties; a lone diagnostic is never rendered.
    errors.sort_by(|a, b| a.addr().cmp(b.addr()));
    for tie in errors.chunk_by_mut(|a, b| a.addr() == b.addr()) {
        tie.sort_by_cached_key(ToString::to_string);
    }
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
        retained_indexes,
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
    evaluated.plan.plan_digest = evaluated.digest_for(original, branch, graph.nodes(), None)?;
    Ok(evaluated)
}

// Check conflicts even before replaying an unrelated, irrevocable pending delete.
pub(super) fn check_preservation(
    graph: &ResourceGraph,
    record: &DeploymentRecord,
) -> Result<(), EngineError> {
    use super::{DeletionPolicy, PendingOp, ResourceKind as K};
    let indices = record
        .inventory()
        .iter()
        .filter(|(a, _)| a.kind == K::AutoIndex && !graph.nodes().contains_key(*a))
        .map(|(a, i)| (a, &i.physical, &i.context))
        .chain(
            record
                .retiring()
                .values()
                .map(|r| (&r.addr, &r.old.physical, &r.old.context)),
        )
        .chain(
            record
                .pending()
                .values()
                .filter(|p| !graph.nodes().contains_key(&p.addr))
                .map(|p| (&p.addr, &p.physical, &p.desired["publication"])),
        );
    let mut protected = std::collections::BTreeSet::new();
    for (_, name, context) in indices.filter(|(a, _, _)| a.kind == K::AutoIndex) {
        protected.insert((K::Bucket, name.0.clone()));
        let table = match context["targetTable"].as_str() {
            Some(table) => table.to_owned(),
            None => contracts::auto_rag::default_bucket_auto_index_table(name.as_str()).map_err(
                |_| super::StateError::Storage("Cannot establish retained Auto-Index table".into()),
            )?,
        };
        protected.insert((K::Table, table));
    }
    if protected.is_empty() {
        return Ok(());
    }
    let deletes = record
        .inventory()
        .iter()
        .filter(|(a, i)| i.deletion == DeletionPolicy::Delete && !graph.nodes().contains_key(*a))
        .map(|(a, i)| (a, &i.physical))
        .chain(
            record
                .retiring()
                .values()
                .map(|r| (&r.addr, &r.old.physical)),
        )
        .chain(
            record
                .pending()
                .values()
                .filter(|p| {
                    matches!(p.op, PendingOp::Delete { .. })
                        || (p.deletion == DeletionPolicy::Delete
                            && !graph.nodes().contains_key(&p.addr))
                })
                .map(|p| (&p.addr, &p.physical)),
        );
    for (addr, name) in deletes {
        if protected.contains(&(addr.kind, name.0.clone())) {
            return Err(super::StateError::Storage(format!("Cannot delete {addr} ({name}). Preserve the Auto-Index bucket and backing table with deletionPolicy = retain.")).into());
        }
    }
    Ok(())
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
