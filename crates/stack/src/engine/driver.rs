//! Resource driver port and registry for the generic reconcile engine.

use crate::engine::error::{DriverError, EngineError, StateError};
use crate::engine::state::{Lease, StackTarget};
use crate::engine::types::{
    DependencyBinding, Digest, FieldDiff, Live, PhysicalId, ReplaceStrategy, ResourceKind,
    ResourceNode,
};
use async_trait::async_trait;
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::Arc;

/// Current mutation authority. The driver must convey the target and lease token to the
/// authoritative mutation endpoint; a local checkpoint by itself is not a remote fence.
#[async_trait]
pub trait MutationFence: Send + Sync {
    async fn publication_guard(&self) -> Option<tokio::sync::MutexGuard<'_, ()>> {
        None
    }
    fn target(&self) -> &StackTarget;
    fn lease(&self) -> Lease;
    async fn checkpoint(&self) -> Result<(), StateError>;
}

/// Evidence collected while observing a resource, including reviewed inputs
/// needed even for a missing resource (e.g. the version on a role create).
#[derive(Default)]
pub struct Review<'a> {
    pub fence: Option<&'a dyn MutationFence>,
    pub record: Option<&'a super::DeploymentRecord>,
    pub prepared: Option<ResourceNode>,
}

/// Service-specific resource driver port invoked by the reconcile engine.
///
/// Every mutating method must be safe under ensure-style retries, and `delete` must treat
/// an already-absent resource as success. Every mutation must be fenced at its authoritative
/// linearization point against the current deployment lease (including delayed completion or
/// retry after cancellation). A stale token must not be able to publish an effect. The
/// engine's local checkpoint is only a pre-dispatch check, not proof of remote completion.
/// A driver whose service cannot provide this guarantee must reject mutations.
#[async_trait]
pub trait Driver: Send + Sync {
    /// Resource kind handled by this driver.
    fn kind(&self) -> ResourceKind;

    /// Observes the current live state of `node`. With an ID this must be an exact lookup,
    /// never a fallback to the desired physical name. Without an ID it looks up that name.
    /// Present observations include the actual live dependency bindings.
    async fn describe(
        &self,
        node: &ResourceNode,
        id: Option<&PhysicalId>,
        review: &mut Review<'_>,
    ) -> Result<Live, DriverError>;

    /// Signed catalog observation must carry the current deployment lease.
    fn observation_requires_lease(&self) -> bool {
        false
    }
    /// Some services release live observations only after recovered ownership
    /// has been persisted in inventory.
    fn commit_create_before_observation(&self) -> bool {
        false
    }
    /// Only a terminal owner receipt can settle an interrupted delete.
    fn replay_pending_delete(&self) -> bool {
        false
    }

    /// Read-only lookup of a journaled creation by its unique idempotency identity;
    /// never replay the mutation or adopt a name match alone. An absent observation
    /// under a new exclusive lease is final for the earlier holder because of fencing.
    async fn recover_create(
        &self,
        node: &ResourceNode,
        operation_id: &Digest,
        bindings: &[DependencyBinding],
        fence: Option<&dyn MutationFence>,
    ) -> Result<Live, DriverError>;

    /// Some services require a current lease even to inspect a creation receipt.
    fn recovery_requires_lease(&self) -> bool {
        false
    }

    /// Check the policy for both initial adoption and later edits to an adopted identity.
    fn validate_adoption(&self, _node: &ResourceNode) -> Result<(), super::PlanError> {
        Ok(())
    }

    /// Pure non-binding field diff between `node.desired` and the observed JSON.
    /// Physical dependency identities are observed and supplied separately as bindings;
    /// they must not be taken from a cached desired-field diff.
    fn diff(&self, node: &ResourceNode, live: &Value) -> FieldDiff;

    /// Strategy used when an immutable field changes on a replaceable (non-data) resource.
    fn replace_strategy(&self) -> ReplaceStrategy;

    /// Classifies a change of physical dependency bindings before writes begin.
    fn binding_change_requires_replacement(&self, node: &ResourceNode) -> bool;

    /// Creates a distinct resource using the journaled idempotency key and current bindings.
    /// A retry of the same operation must return the same created identity.
    async fn create(
        &self,
        node: &ResourceNode,
        bindings: &[DependencyBinding],
        operation_id: &Digest,
        fence: &dyn MutationFence,
    ) -> Result<PhysicalId, DriverError>;

    /// Updates mutable fields and reconciles all supplied bindings on an existing resource.
    /// An empty field diff can still require a binding update.
    async fn update(
        &self,
        node: &ResourceNode,
        id: &PhysicalId,
        operation: &Digest,
        diff: &FieldDiff,
        bindings: &[DependencyBinding],
        fence: &dyn MutationFence,
    ) -> Result<(), DriverError>;

    /// Deletes the exact physical identity. An already-absent resource counts as success.
    /// Must not implicitly cascade into other resources: if a still-live dependency
    /// prevents safe deletion, fail without changing either resource.
    async fn delete(
        &self,
        node: &ResourceNode,
        id: &PhysicalId,
        operation: Option<&Digest>,
        fence: &dyn MutationFence,
    ) -> Result<(), DriverError>;
}

/// Registry mapping each [`ResourceKind`] to its single canonical [`Driver`] implementation.
#[derive(Default, Clone)]
pub struct DriverRegistry {
    drivers: BTreeMap<ResourceKind, Arc<dyn Driver>>,
}

impl DriverRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a driver for its declared [`Driver::kind`].
    pub fn register(&mut self, driver: Arc<dyn Driver>) {
        self.drivers.insert(driver.kind(), driver);
    }

    /// Builder-style driver registration.
    pub fn with_driver(mut self, driver: Arc<dyn Driver>) -> Self {
        self.register(driver);
        self
    }

    /// Looks up the driver for `kind`, failing closed if unregistered.
    pub fn get(&self, kind: ResourceKind) -> Result<&Arc<dyn Driver>, EngineError> {
        self.drivers
            .get(&kind)
            .ok_or(EngineError::MissingDriver(kind))
    }

    /// Observes `node` through its registered driver and fails closed if an exact-ID lookup
    /// returns a different physical identity.
    pub(crate) async fn describe_checked(
        &self,
        node: &ResourceNode,
        id: Option<&PhysicalId>,
        review: &mut Review<'_>,
    ) -> Result<Live, EngineError> {
        let live = self
            .get(node.addr.kind)?
            .describe(node, id, review)
            .await
            .map_err(|source| EngineError::Driver {
                addr: node.addr.clone(),
                source,
            })?;
        if let (Some(expected), Live::Present { id: actual, .. }) = (id, &live)
            && actual != expected
        {
            return Err(EngineError::Driver {
                addr: node.addr.clone(),
                source: DriverError::failed("exact identity lookup returned a different ID"),
            });
        }
        Ok(live)
    }
}
