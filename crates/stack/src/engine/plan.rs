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
    DeploymentRecord, InventoryItem, JournalEntry, StackBranchBinding, StackStatePort, StackTarget,
};
use crate::engine::types::{
    Change, ChangeAction, Digest, DriftReport, FieldChange, Live, PLAN_FORMAT_V1, Plan,
    PlanOptions, ResourceAddr,
};
use classify::{classify, validate_unique_ownership};
use cleanup::{cleanup_waves, validate_detach};
use observe::{observe_initial, verify_retained_bindings};
use serde::{Serialize, Serializer, ser};
use serde_json::Value;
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

pub(crate) struct PriorPolicy {
    pub(crate) desired: Value,
    pub(crate) digest: Digest,
}

pub(crate) struct PriorView<'a> {
    pub(crate) stack_branch: Option<&'a StackBranchBinding>,
    pub(crate) policies: &'a BTreeMap<ResourceAddr, PriorPolicy>,
}

trait FieldPatch: Sized {
    fn field<S: ser::SerializeStruct>(
        &mut self,
        inner: &mut S,
        key: &'static str,
        value: &(impl Serialize + ?Sized),
    ) -> Result<(), S::Error>;
    fn finish<S: ser::SerializeStruct>(self, inner: S) -> Result<S::Ok, S::Error> {
        inner.end()
    }
}

struct PatchStruct<S, P>(S, P);

struct Patched<'a, T, P>(&'a T, Option<P>);
impl<T: Serialize, P: FieldPatch + Copy> Serialize for Patched<'_, T, P> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self.1 {
            None => self.0.serialize(s),
            Some(patch) => self.0.serialize(PatchStruct(s, patch)),
        }
    }
}

macro_rules! err_struct {
    ($($f:ident($($a:ty),*)),* $(,)?) => {
        $(fn $f(self $(, _: $a)*) -> Result<Self::Ok, Self::Error> {
            Err(ser::Error::custom("expected struct"))
        })*
    };
}

macro_rules! err_compound {
    ($($f:ident($($a:ty),*) -> $r:ident),* $(,)?) => {
        $(fn $f(self $(, _: $a)*) -> Result<Self::$r, Self::Error> {
            Err(ser::Error::custom("expected struct"))
        })*
    };
}

impl<S: Serializer, P: FieldPatch> Serializer for PatchStruct<S, P> {
    type Ok = S::Ok;
    type Error = S::Error;
    type SerializeSeq = ser::Impossible<S::Ok, S::Error>;
    type SerializeTuple = ser::Impossible<S::Ok, S::Error>;
    type SerializeTupleStruct = ser::Impossible<S::Ok, S::Error>;
    type SerializeTupleVariant = ser::Impossible<S::Ok, S::Error>;
    type SerializeMap = ser::Impossible<S::Ok, S::Error>;
    type SerializeStruct = PatchStruct<S::SerializeStruct, P>;
    type SerializeStructVariant = ser::Impossible<S::Ok, S::Error>;

    err_struct!(
        serialize_bool(bool),
        serialize_i8(i8),
        serialize_i16(i16),
        serialize_i32(i32),
        serialize_i64(i64),
        serialize_i128(i128),
        serialize_u8(u8),
        serialize_u16(u16),
        serialize_u32(u32),
        serialize_u64(u64),
        serialize_u128(u128),
        serialize_f32(f32),
        serialize_f64(f64),
        serialize_char(char),
        serialize_str(&str),
        serialize_bytes(&[u8]),
        serialize_none(),
        serialize_unit(),
        serialize_unit_struct(&'static str),
        serialize_unit_variant(&'static str, u32, &'static str),
    );
    fn serialize_some<T: Serialize + ?Sized>(self, _: &T) -> Result<Self::Ok, Self::Error> {
        Err(ser::Error::custom("expected struct"))
    }
    fn serialize_newtype_struct<T: Serialize + ?Sized>(
        self,
        _: &'static str,
        _: &T,
    ) -> Result<Self::Ok, Self::Error> {
        Err(ser::Error::custom("expected struct"))
    }
    fn serialize_newtype_variant<T: Serialize + ?Sized>(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: &T,
    ) -> Result<Self::Ok, Self::Error> {
        Err(ser::Error::custom("expected struct"))
    }
    err_compound!(
        serialize_seq(Option<usize>) -> SerializeSeq,
        serialize_tuple(usize) -> SerializeTuple,
        serialize_tuple_struct(&'static str, usize) -> SerializeTupleStruct,
        serialize_tuple_variant(&'static str, u32, &'static str, usize) -> SerializeTupleVariant,
        serialize_map(Option<usize>) -> SerializeMap,
        serialize_struct_variant(&'static str, u32, &'static str, usize) -> SerializeStructVariant,
    );
    fn serialize_struct(
        self,
        name: &'static str,
        len: usize,
    ) -> Result<Self::SerializeStruct, Self::Error> {
        Ok(PatchStruct(self.0.serialize_struct(name, len)?, self.1))
    }
}

impl<S: ser::SerializeStruct, P: FieldPatch> ser::SerializeStruct for PatchStruct<S, P> {
    type Ok = S::Ok;
    type Error = S::Error;

    fn serialize_field<T: Serialize + ?Sized>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), Self::Error> {
        self.1.field(&mut self.0, key, value)
    }

    fn end(self) -> Result<Self::Ok, Self::Error> {
        self.1.finish(self.0)
    }
}

#[derive(Clone, Copy)]
struct StackBranchPatch<'a> {
    stack_branch: Option<&'a StackBranchBinding>,
    emitted: bool,
}

impl FieldPatch for StackBranchPatch<'_> {
    fn field<S: ser::SerializeStruct>(
        &mut self,
        inner: &mut S,
        key: &'static str,
        value: &(impl Serialize + ?Sized),
    ) -> Result<(), S::Error> {
        if key != "stackBranch" {
            return inner.serialize_field(key, value);
        }
        self.emitted = true;
        self.stack_branch
            .map_or(Ok(()), |sb| inner.serialize_field(key, sb))
    }

    fn finish<S: ser::SerializeStruct>(self, mut inner: S) -> Result<S::Ok, S::Error> {
        if !self.emitted
            && let Some(sb) = self.stack_branch
        {
            inner.serialize_field("stackBranch", sb)?;
        }
        inner.end()
    }
}

#[derive(Clone, Copy)]
struct NodePatch<'a>(&'a PriorPolicy);
impl FieldPatch for NodePatch<'_> {
    fn field<S: ser::SerializeStruct>(
        &mut self,
        inner: &mut S,
        key: &'static str,
        value: &(impl Serialize + ?Sized),
    ) -> Result<(), S::Error> {
        match key {
            "desired" => inner.serialize_field(key, &self.0.desired),
            "desiredDigest" => inner.serialize_field(key, &self.0.digest),
            _ => inner.serialize_field(key, value),
        }
    }
}

struct PriorPrepared<'a> {
    prepared: &'a BTreeMap<ResourceAddr, super::ResourceNode>,
    policies: Option<&'a BTreeMap<ResourceAddr, PriorPolicy>>,
}

impl PriorPrepared<'_> {
    fn is_empty(&self) -> bool {
        self.prepared.is_empty()
    }
}

impl Serialize for PriorPrepared<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let Some(policies) = self.policies else {
            return s.collect_seq(self.prepared.values());
        };
        s.collect_seq(
            self.prepared
                .iter()
                .map(|(addr, node)| Patched(node, policies.get(addr).map(NodePatch))),
        )
    }
}

#[derive(Clone, Copy)]
struct AfterPatch<'a>(&'a Value);
impl FieldPatch for AfterPatch<'_> {
    fn field<S: ser::SerializeStruct>(
        &mut self,
        inner: &mut S,
        key: &'static str,
        value: &(impl Serialize + ?Sized),
    ) -> Result<(), S::Error> {
        match key {
            "after" => inner.serialize_field(key, self.0),
            _ => inner.serialize_field(key, value),
        }
    }
}

#[derive(Clone, Copy)]
struct ChangePatch<'a> {
    fields: &'a [FieldChange],
    logical: &'a str,
    live: &'a Value,
    prior: &'a Value,
}

impl Serialize for ChangePatch<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.fields.iter().map(|field| {
            let after = (field.path.strip_prefix("/iam/policies/") == Some(self.logical)
                && field.after == *self.live)
                .then_some(AfterPatch(self.prior));
            Patched(field, after)
        }))
    }
}

impl FieldPatch for ChangePatch<'_> {
    fn field<S: ser::SerializeStruct>(
        &mut self,
        inner: &mut S,
        key: &'static str,
        value: &(impl Serialize + ?Sized),
    ) -> Result<(), S::Error> {
        match key {
            "fields" => inner.serialize_field(key, self),
            _ => inner.serialize_field(key, value),
        }
    }
}

struct PriorChanges<'a> {
    changes: &'a [Change],
    nodes: &'a BTreeMap<ResourceAddr, super::ResourceNode>,
    policies: Option<&'a BTreeMap<ResourceAddr, PriorPolicy>>,
}

impl Serialize for PriorChanges<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let Some(policies) = self.policies else {
            return self.changes.serialize(s);
        };
        s.collect_seq(self.changes.iter().map(|ch| {
            let patch = policies.get(&ch.addr).and_then(|p| {
                Some(ChangePatch {
                    fields: &ch.fields,
                    logical: ch.addr.logical.as_str(),
                    live: &self.nodes.get(&ch.addr)?.desired,
                    prior: &p.desired,
                })
            });
            Patched(ch, patch)
        }))
    }
}

struct BranchNodes<'a> {
    nodes: &'a BTreeMap<ResourceAddr, super::ResourceNode>,
    policies: Option<&'a BTreeMap<ResourceAddr, PriorPolicy>>,
}

impl Serialize for BranchNodes<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.nodes.iter().map(|(addr, node)| {
            let digest = self
                .policies
                .and_then(|p| p.get(addr))
                .map_or(&node.desired_digest, |p| &p.digest);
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
struct PlanDigestInput<'a> {
    original: Patched<'a, DeploymentRecord, StackBranchPatch<'a>>,
    recovered: Patched<'a, DeploymentRecord, StackBranchPatch<'a>>,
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

impl EvaluatedPlan {
    pub(crate) fn digest_for(
        &self,
        original: &DeploymentRecord,
        branch: Option<&BranchPlanContext>,
        nodes: &BTreeMap<ResourceAddr, super::ResourceNode>,
        prior: Option<PriorView<'_>>,
    ) -> Result<Digest, EngineError> {
        let sb = prior.as_ref().map(|p| StackBranchPatch {
            stack_branch: p.stack_branch,
            emitted: false,
        });
        let policies = prior.map(|p| p.policies).filter(|p| !p.is_empty());
        canonical_json_digest(&PlanDigestInput {
            original: Patched(original, sb),
            recovered: Patched(&self.record, sb),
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
    evaluated.plan.plan_digest = evaluated.digest_for(original, branch, graph.nodes(), None)?;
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
