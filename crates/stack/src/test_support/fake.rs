//! Deterministic fake drivers and shared cluster harness for testing the reconcile engine.

use super::TestAuthority;
use crate::engine::driver::{Driver, DriverRegistry, MutationFence};
use crate::engine::error::DriverError;
use crate::engine::types::{
    DependencyBinding, Digest, FieldChange, FieldDiff, Live, PhysicalId, PhysicalName,
    ReplaceStrategy, ResourceAddr, ResourceKind, ResourceNode,
};
use async_trait::async_trait;
use model::AtomicPeak;
use parking_lot::Mutex;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;
use tokio::sync::Notify;

/// Kind of mutating operation recorded in [`FakeCluster::events`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FakeOp {
    Create,
    Update,
    Delete,
}

/// Chronological mutation log entry recorded by [`FakeCluster`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FakeEvent {
    pub op: FakeOp,
    pub kind: ResourceKind,
    pub addr: Option<ResourceAddr>,
    pub physical: Option<PhysicalName>,
    pub id: PhysicalId,
}

/// Live resource record stored inside [`FakeCluster`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FakeLiveResource {
    pub kind: ResourceKind,
    pub addr: Option<ResourceAddr>,
    pub physical: PhysicalName,
    pub observed: Value,
    pub owned_marker: Option<String>,
    pub seq: u64,
    pub bindings: Vec<DependencyBinding>,
    pub operation_id: Option<Digest>,
}

/// Crash-injection trigger that suspends the driver immediately after mutation `target_seq`
/// succeeds, letting a test abort the apply task before journaling `Committed`/`Removed`.
#[derive(Clone)]
pub struct CrashTrigger {
    pub target_seq: usize,
    pub reached: Arc<Notify>,
}

/// Pauses a remote mutation before it reaches the authoritative lease check.
/// The remote task outlives cancellation of the apply future.
#[derive(Clone)]
pub struct RemoteGate {
    pub op: FakeOp,
    pub started: Arc<Notify>,
    pub resume: Arc<Notify>,
    pub finished: Arc<Notify>,
}

#[derive(Default)]
struct ClusterState {
    resources: BTreeMap<PhysicalId, FakeLiveResource>,
    aliases: BTreeMap<(ResourceKind, PhysicalName), PhysicalId>,
    events: Vec<FakeEvent>,
    create_counts: BTreeMap<ResourceAddr, usize>,
    update_counts: BTreeMap<ResourceAddr, usize>,
    delete_counts: BTreeMap<PhysicalId, usize>,
    fail_create_once: BTreeSet<ResourceAddr>,
    fail_update_once: BTreeSet<ResourceAddr>,
    fail_delete_once: BTreeSet<PhysicalId>,
    describe_latency: Duration,
    describe_latency_by_kind: BTreeMap<ResourceKind, Duration>,
    mutation_latency: Duration,
    crash_trigger: Option<CrashTrigger>,
    remote_gate: Option<RemoteGate>,
    strict_dependency_deletes: bool,
}

/// Shared in-memory live cloud backend backing a set of [`FakeDriver`] instances.
pub struct FakeCluster {
    pub observation_gate: Option<(Notify, Notify)>,
    pub described_nodes: Mutex<Option<Vec<usize>>>,
    pub diff_buffer: AtomicUsize,
    pub update_buffer: AtomicUsize,
    next_id: AtomicU64,
    total_mutations: AtomicUsize,
    in_flight_describes: AtomicUsize,
    peak_describes: AtomicPeak,
    state: Mutex<ClusterState>,
}

impl Default for FakeCluster {
    fn default() -> Self {
        Self::new()
    }
}

impl FakeCluster {
    pub fn new() -> Self {
        Self {
            observation_gate: None,
            described_nodes: Mutex::new(None),
            diff_buffer: AtomicUsize::default(),
            update_buffer: AtomicUsize::default(),
            next_id: AtomicU64::new(1),
            total_mutations: AtomicUsize::new(0),
            in_flight_describes: AtomicUsize::new(0),
            peak_describes: AtomicPeak::new(0),
            state: Mutex::new(ClusterState::default()),
        }
    }

    /// Builds a [`DriverRegistry`] containing a [`FakeDriver`] for all 12 [`ResourceKind`]s.
    pub fn registry<A: TestAuthority>(self: &Arc<Self>, authority: &A) -> DriverRegistry {
        let mut reg = DriverRegistry::new();
        for kind in ResourceKind::ALL {
            reg.register(Arc::new(FakeDriver::new(Arc::clone(self), kind, authority)));
        }
        reg
    }

    /// Sets artificial latency injected into every `describe` call.
    pub fn set_describe_latency(&self, latency: Duration) {
        self.state.lock().describe_latency = latency;
    }

    pub fn set_kind_describe_latency(&self, kind: ResourceKind, latency: Duration) {
        self.state
            .lock()
            .describe_latency_by_kind
            .insert(kind, latency);
    }

    pub fn enforce_dependencies(&self) {
        self.state.lock().strict_dependency_deletes = true;
    }

    pub fn set_remote_gate(&self, gate: RemoteGate) {
        self.state.lock().remote_gate = Some(gate);
    }

    /// Sets artificial latency injected into every mutating driver call.
    pub fn set_mutation_latency(&self, latency: Duration) {
        self.state.lock().mutation_latency = latency;
    }

    /// Arms a crash trigger that halts immediately after the `target_seq`-th mutation completes.
    pub fn set_crash_trigger(&self, trigger: Option<CrashTrigger>) {
        self.state.lock().crash_trigger = trigger;
    }

    /// Injects a single transient `create` failure for `addr`.
    pub fn fail_next_create(&self, addr: ResourceAddr) {
        self.state.lock().fail_create_once.insert(addr);
    }

    /// Injects a single transient `update` failure for `addr`.
    pub fn fail_next_update(&self, addr: ResourceAddr) {
        self.state.lock().fail_update_once.insert(addr);
    }

    /// Injects a single transient `delete` failure for `id`.
    pub fn fail_next_delete(&self, id: PhysicalId) {
        self.state.lock().fail_delete_once.insert(id);
    }

    /// Pre-seeds an out-of-band live resource (useful for `NotOwned`, `Adopt`, and drift tests).
    pub fn seed_live(
        &self,
        kind: ResourceKind,
        physical: impl Into<PhysicalName>,
        id: impl Into<PhysicalId>,
        observed: Value,
    ) {
        let seq = self.next_id.fetch_add(1, Ordering::Relaxed);
        let physical = physical.into();
        let id = id.into();
        self.state.lock().resources.insert(
            id,
            FakeLiveResource {
                kind,
                addr: None,
                physical,
                observed,
                owned_marker: None,
                seq,
                bindings: Vec::new(),
                operation_id: None,
            },
        );
    }

    pub fn seed_alias(&self, kind: ResourceKind, name: PhysicalName, id: PhysicalId) {
        self.state.lock().aliases.insert((kind, name), id);
    }

    pub fn bind_live(&self, id: &PhysicalId, bindings: Vec<DependencyBinding>) {
        let mut state = self.state.lock();
        let Some(resource) = state.resources.get_mut(id) else {
            panic!("missing seeded resource {id}");
        };
        resource.bindings = bindings;
    }

    /// Mutates a live resource out-of-band to simulate external drift.
    pub fn mutate_live(&self, id: &PhysicalId, observed: Value) -> bool {
        let mut guard = self.state.lock();
        if let Some(res) = guard.resources.get_mut(id) {
            res.observed = observed;
            true
        } else {
            false
        }
    }

    /// Deletes a live resource out-of-band to simulate external deletion drift.
    pub fn delete_live(&self, id: &PhysicalId) -> bool {
        self.state.lock().resources.remove(id).is_some()
    }

    /// Returns a snapshot of all live resources currently present in the fake cluster.
    pub fn live_resources(&self) -> BTreeMap<PhysicalId, FakeLiveResource> {
        self.state.lock().resources.clone()
    }

    /// Returns the chronological mutation log.
    pub fn events(&self) -> Vec<FakeEvent> {
        self.state.lock().events.clone()
    }

    /// Clears the chronological mutation log and resets total mutation counter.
    pub fn clear_events(&self) {
        self.state.lock().events.clear();
    }

    /// Total count of driver mutations (`create` + `update` + `delete`) executed so far.
    pub fn total_mutations(&self) -> usize {
        self.total_mutations.load(Ordering::SeqCst)
    }

    /// Number of `create` calls executed for `addr`.
    pub fn create_count(&self, addr: &ResourceAddr) -> usize {
        self.state
            .lock()
            .create_counts
            .get(addr)
            .copied()
            .unwrap_or(0)
    }

    /// Map of all per-address `create` counts.
    pub fn all_create_counts(&self) -> BTreeMap<ResourceAddr, usize> {
        self.state.lock().create_counts.clone()
    }

    /// Peak concurrent `describe` calls observed across the cluster.
    pub fn peak_describes(&self) -> usize {
        usize::try_from(self.peak_describes.load()).unwrap_or(usize::MAX)
    }

    /// Resets the observed peak `describe` concurrency watermark.
    pub fn reset_peak_describes(&self) {
        self.peak_describes.reset();
    }

    async fn maybe_trigger_crash(&self, seq: usize) {
        let trigger = {
            let guard = self.state.lock();
            guard
                .crash_trigger
                .as_ref()
                .filter(|t| t.target_seq == seq)
                .cloned()
        };
        if let Some(trigger) = trigger {
            trigger.reached.notify_one();
            std::future::pending::<()>().await;
        }
    }
}

struct InFlightGuard<'a> {
    counter: &'a AtomicUsize,
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Configurable fake [`Driver`] backed by a shared [`FakeCluster`].
pub struct FakeDriver<A> {
    pub leased_recovery: bool,
    cluster: Arc<FakeCluster>,
    kind: ResourceKind,
    replace_strategy: ReplaceStrategy,
    immutable_fields: BTreeSet<String>,
    authority: A,
}

impl<A: TestAuthority> FakeDriver<A> {
    /// Creates a fake driver with sensible default strategy and immutable fields for `kind`.
    pub fn new(cluster: Arc<FakeCluster>, kind: ResourceKind, authority: &A) -> Self {
        let replace_strategy = match kind {
            ResourceKind::Function | ResourceKind::Trigger => ReplaceStrategy::CreateBeforeDelete,
            _ => ReplaceStrategy::DeleteBeforeCreate,
        };
        let immutable_fields: BTreeSet<String> = [
            "immutable",
            "engine",
            "partitionKey",
            "runtime",
            "fifo",
            "name",
        ]
        .into_iter()
        .map(ToOwned::to_owned)
        .collect();

        Self {
            cluster,
            kind,
            leased_recovery: false,
            replace_strategy,
            immutable_fields,
            authority: authority.clone(),
        }
    }

    /// Overrides the driver's [`ReplaceStrategy`].
    pub fn with_replace_strategy(mut self, strategy: ReplaceStrategy) -> Self {
        self.replace_strategy = strategy;
        self
    }

    async fn remote_mutation<T, F>(
        &self,
        op: FakeOp,
        fence: &dyn MutationFence,
        effect: F,
    ) -> Result<T, DriverError>
    where
        T: Send + 'static,
        F: FnOnce(&mut ClusterState, &FakeCluster) -> Result<T, DriverError> + Send + 'static,
    {
        let cluster = Arc::clone(&self.cluster);
        let authority = self.authority.clone();
        let target = fence.target().clone();
        let lease = fence.lease();
        // Simulate an independently executing service request, not cancellation-safe local work.
        tokio::spawn(async move {
            let (latency, gate) = {
                let mut state = cluster.state.lock();
                let gate = if state.remote_gate.as_ref().is_some_and(|g| g.op == op) {
                    state.remote_gate.take()
                } else {
                    None
                };
                (state.mutation_latency, gate)
            };
            if let Some(gate) = &gate {
                gate.started.notify_one();
                gate.resume.notified().await;
            }
            if !latency.is_zero() {
                tokio::time::sleep(latency).await;
            }
            let result = authority
                .with_lease(&target, &lease, || {
                    // Authority lock -> live mutation lock is the only nested lock order.
                    effect(&mut cluster.state.lock(), &cluster)
                })
                .map_err(|err| DriverError::failed(err.to_string()));
            if let Some(gate) = &gate {
                gate.finished.notify_one();
            }
            result?
        })
        .await
        .map_err(|err| DriverError::failed(err.to_string()))?
    }
}

#[async_trait]
impl<A: TestAuthority> Driver for FakeDriver<A> {
    fn kind(&self) -> ResourceKind {
        self.kind
    }

    fn observation_requires_lease(&self) -> bool {
        self.cluster.observation_gate.is_some()
    }

    async fn describe(
        &self,
        node: &ResourceNode,
        id: Option<&PhysicalId>,
        review: &mut crate::engine::Review<'_>,
    ) -> Result<Live, DriverError> {
        if let Some((entered, resume)) = &self.cluster.observation_gate {
            assert!(review.fence.is_some());
            entered.notify_one();
            resume.notified().await;
        }
        if let Some(nodes) = self.cluster.described_nodes.lock().as_mut() {
            nodes.push(std::ptr::from_ref(node).addr());
        }
        let current = self
            .cluster
            .in_flight_describes
            .fetch_add(1, Ordering::SeqCst)
            + 1;
        let _ = self
            .cluster
            .peak_describes
            .observe(u64::try_from(current).unwrap_or(u64::MAX));
        let _guard = InFlightGuard {
            counter: &self.cluster.in_flight_describes,
        };

        let latency = {
            let state = self.cluster.state.lock();
            state
                .describe_latency_by_kind
                .get(&self.kind)
                .copied()
                .unwrap_or(state.describe_latency)
        };
        if !latency.is_zero() {
            tokio::time::sleep(latency).await;
        }

        let guard = self.cluster.state.lock();
        if let Some(pid) = id {
            if let Some(res) = guard.resources.get(pid)
                && res.kind == self.kind
            {
                return Ok(Live::Present {
                    id: pid.clone(),
                    observed: res.observed.clone(),
                    owned_marker: res.owned_marker.clone(),
                    bindings: res.bindings.clone(),
                });
            }
            return Ok(Live::Absent);
        }

        // Lookup by (kind, physical) returning the most recently created matching resource.
        if let Some(pid) = guard.aliases.get(&(self.kind, node.physical.clone()))
            && let Some(res) = guard.resources.get(pid)
        {
            return Ok(Live::Present {
                id: pid.clone(),
                observed: res.observed.clone(),
                owned_marker: res.owned_marker.clone(),
                bindings: res.bindings.clone(),
            });
        }
        let found = guard
            .resources
            .iter()
            .filter(|(_, res)| res.kind == self.kind && res.physical == node.physical)
            .max_by_key(|(_, res)| res.seq);

        match found {
            Some((pid, res)) => Ok(Live::Present {
                id: pid.clone(),
                observed: res.observed.clone(),
                owned_marker: res.owned_marker.clone(),
                bindings: res.bindings.clone(),
            }),
            None => Ok(Live::Absent),
        }
    }

    fn recovery_requires_lease(&self) -> bool {
        self.leased_recovery
    }

    async fn recover_create(
        &self,
        node: &ResourceNode,
        operation_id: &Digest,
        bindings: &[DependencyBinding],
        fence: Option<&dyn MutationFence>,
    ) -> Result<Live, DriverError> {
        if self.leased_recovery {
            assert!(
                matches!(fence, Some(current) if current.checkpoint().await.is_ok()),
                "receipt lookup requires the current lease"
            );
        }
        let guard = self.cluster.state.lock();
        let found = guard.resources.iter().find(|(_, resource)| {
            resource.kind == self.kind
                && resource.addr.as_ref() == Some(&node.addr)
                && resource.physical == node.physical
                && resource.operation_id.as_ref() == Some(operation_id)
        });
        if self.leased_recovery
            && let Some((_, resource)) = found
        {
            assert_eq!(resource.bindings, bindings);
        }
        Ok(match found {
            Some((id, resource)) => Live::Present {
                id: id.clone(),
                observed: resource.observed.clone(),
                owned_marker: resource.owned_marker.clone(),
                bindings: resource.bindings.clone(),
            },
            None => Live::Absent,
        })
    }

    fn diff(&self, node: &ResourceNode, live: &Value) -> FieldDiff {
        let empty = Map::new();
        let desired_obj = node.desired.as_object().unwrap_or(&empty);
        let live_obj = live.as_object().unwrap_or(&empty);

        let mut keys: BTreeSet<&str> = BTreeSet::new();
        for k in desired_obj.keys() {
            keys.insert(k.as_str());
        }
        for k in live_obj.keys() {
            keys.insert(k.as_str());
        }

        let mut changes = Vec::new();
        for key in keys {
            let before = live_obj.get(key).cloned().unwrap_or(Value::Null);
            let after = desired_obj.get(key).cloned().unwrap_or(Value::Null);
            if before != after {
                changes.push(FieldChange {
                    path: format!("/{key}"),
                    before,
                    after,
                    immutable: self.immutable_fields.contains(key),
                });
            }
        }
        self.cluster
            .diff_buffer
            .store(changes.as_ptr().addr(), Ordering::Relaxed);
        FieldDiff::from_changes(changes)
    }

    fn replace_strategy(&self) -> ReplaceStrategy {
        self.replace_strategy
    }

    fn binding_change_requires_replacement(&self, _node: &ResourceNode) -> bool {
        false
    }

    async fn create(
        &self,
        node: &ResourceNode,
        bindings: &[DependencyBinding],
        operation_id: &Digest,
        fence: &dyn MutationFence,
    ) -> Result<PhysicalId, DriverError> {
        let node = node.clone();
        let bindings = bindings.to_vec();
        let operation_id = operation_id.clone();
        let strategy = self.replace_strategy;
        let kind = self.kind;
        let (id, seq) = self
            .remote_mutation(FakeOp::Create, fence, move |guard, cluster| {
                if guard.fail_create_once.remove(&node.addr) {
                    return Err(DriverError::retryable(format!(
                        "injected create failure for {}",
                        node.addr
                    )));
                }
                if let Some((id, _)) = guard
                    .resources
                    .iter()
                    .find(|(_, res)| res.operation_id.as_ref() == Some(&operation_id))
                {
                    return Ok((id.clone(), None));
                }
                validate_bindings(guard, &bindings)?;
                let id_seq = cluster.next_id.fetch_add(1, Ordering::Relaxed);
                let id = match strategy {
                    ReplaceStrategy::CreateBeforeDelete => PhysicalId(format!(
                        "{}:{}:{id_seq}",
                        kind.as_str(),
                        node.physical.as_str()
                    )),
                    ReplaceStrategy::DeleteBeforeCreate => {
                        let candidate =
                            PhysicalId(format!("{}:{}", kind.as_str(), node.physical.as_str()));
                        if guard.resources.contains_key(&candidate) {
                            return Err(DriverError::Conflict);
                        }
                        candidate
                    }
                };
                guard.resources.insert(
                    id.clone(),
                    FakeLiveResource {
                        kind,
                        addr: Some(node.addr.clone()),
                        physical: node.physical.clone(),
                        observed: node.desired.clone(),
                        owned_marker: Some(node.addr.to_key()),
                        seq: id_seq,
                        bindings,
                        operation_id: Some(operation_id),
                    },
                );
                *guard.create_counts.entry(node.addr.clone()).or_insert(0) += 1;
                guard.events.push(FakeEvent {
                    op: FakeOp::Create,
                    kind,
                    addr: Some(node.addr),
                    physical: Some(node.physical),
                    id: id.clone(),
                });
                let seq = cluster.total_mutations.fetch_add(1, Ordering::SeqCst) + 1;
                Ok((id, Some(seq)))
            })
            .await?;
        if let Some(seq) = seq {
            self.cluster.maybe_trigger_crash(seq).await;
        }
        Ok(id)
    }

    async fn update(
        &self,
        node: &ResourceNode,
        id: &PhysicalId,
        _: &Digest,
        diff: &FieldDiff,
        bindings: &[DependencyBinding],
        fence: &dyn MutationFence,
    ) -> Result<(), DriverError> {
        self.cluster
            .update_buffer
            .store(diff.changes.as_ptr().addr(), Ordering::Relaxed);
        let node = node.clone();
        let id = id.clone();
        let bindings = bindings.to_vec();
        let kind = self.kind;
        let seq = self
            .remote_mutation(FakeOp::Update, fence, move |guard, cluster| {
                if guard.fail_update_once.remove(&node.addr) {
                    return Err(DriverError::retryable(format!(
                        "injected update failure for {}",
                        node.addr
                    )));
                }
                validate_bindings(guard, &bindings)?;
                let res = guard
                    .resources
                    .get_mut(&id)
                    .ok_or_else(|| DriverError::NotFound(id.0.clone()))?;
                res.observed = node.desired.clone();
                res.owned_marker = Some(node.addr.to_key());
                res.bindings = bindings;
                *guard.update_counts.entry(node.addr.clone()).or_insert(0) += 1;
                guard.events.push(FakeEvent {
                    op: FakeOp::Update,
                    kind,
                    addr: Some(node.addr),
                    physical: Some(node.physical),
                    id,
                });
                Ok(cluster.total_mutations.fetch_add(1, Ordering::SeqCst) + 1)
            })
            .await?;
        self.cluster.maybe_trigger_crash(seq).await;
        Ok(())
    }

    async fn delete(
        &self,
        _: &ResourceNode,
        id: &PhysicalId,
        _: Option<&crate::engine::Digest>,
        fence: &dyn MutationFence,
    ) -> Result<(), DriverError> {
        let id = id.clone();
        let kind = self.kind;
        let seq = self
            .remote_mutation(FakeOp::Delete, fence, move |guard, cluster| {
                if guard.fail_delete_once.remove(&id) {
                    return Err(DriverError::retryable(format!(
                        "injected delete failure for {id}"
                    )));
                }
                if guard.strict_dependency_deletes
                    && guard.resources.values().any(|res| {
                        res.bindings
                            .iter()
                            .any(|binding| binding.addr.kind == kind && binding.id == id)
                    })
                {
                    return Err(DriverError::failed(format!(
                        "cannot delete {id} while live dependents reference it"
                    )));
                }
                let removed = guard.resources.remove(&id);
                *guard.delete_counts.entry(id.clone()).or_insert(0) += 1;
                guard.events.push(FakeEvent {
                    op: FakeOp::Delete,
                    kind,
                    addr: removed.as_ref().and_then(|r| r.addr.clone()),
                    physical: removed.as_ref().map(|r| r.physical.clone()),
                    id,
                });
                Ok(cluster.total_mutations.fetch_add(1, Ordering::SeqCst) + 1)
            })
            .await?;
        self.cluster.maybe_trigger_crash(seq).await;
        Ok(())
    }
}

fn validate_bindings(
    state: &ClusterState,
    bindings: &[DependencyBinding],
) -> Result<(), DriverError> {
    for binding in bindings {
        if !state
            .resources
            .get(&binding.id)
            .is_some_and(|resource| resource.kind == binding.addr.kind)
        {
            return Err(DriverError::failed(format!(
                "missing physical binding for {}",
                binding.addr
            )));
        }
    }
    Ok(())
}
