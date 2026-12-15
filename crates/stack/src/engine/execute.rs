//! Per-resource mutations and lease-fenced journal transitions.

use crate::engine::digest::canonical_json_digest;
use crate::engine::driver::{DriverRegistry, MutationFence};
use crate::engine::error::{EngineError, StateError};
use crate::engine::state::{
    InventoryItem, JournalEntry, Lease, Pending, PendingOp, StackStatePort, StackTarget,
};
use crate::engine::types::{
    AppliedChange, ChangeAction, DependencyBinding, FailedChange, FieldDiff, ReplaceStrategy,
    ResourceAddr, ResourceNode,
};
use async_trait::async_trait;
use parking_lot::Mutex;

pub(crate) struct TaskSuccess {
    pub(crate) applied: Option<AppliedChange>,
    pub(crate) item: InventoryItem,
    pub(crate) metadata_synced: bool,
}

pub(crate) struct ExecContext<'a, S: StackStatePort + ?Sized> {
    pub(crate) target: &'a StackTarget,
    pub(crate) state: &'a S,
    pub(crate) drivers: &'a DriverRegistry,
    pub(crate) lease_slot: &'a Mutex<Lease>,
}

impl<S: StackStatePort + ?Sized> Clone for ExecContext<'_, S> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<S: StackStatePort + ?Sized> Copy for ExecContext<'_, S> {}

#[async_trait]
impl<S: StackStatePort + ?Sized> MutationFence for ExecContext<'_, S> {
    async fn publication_guard(&self) -> Option<tokio::sync::MutexGuard<'_, ()>> {
        Some(self.state.publication_lock()?.lock().await)
    }
    fn target(&self) -> &StackTarget {
        self.target
    }
    fn lease(&self) -> Lease {
        self.lease_slot.lock().clone()
    }
    async fn checkpoint(&self) -> Result<(), StateError> {
        self.state.check_lease(self.target, &self.lease()).await
    }
}

impl<S: StackStatePort + ?Sized> ExecContext<'_, S> {
    pub(crate) async fn journal(&self, entry: JournalEntry) -> Result<(), EngineError> {
        self.state
            .journal(self.target, &self.lease(), entry)
            .await?;
        Ok(())
    }

    fn pending(
        &self,
        node: &ResourceNode,
        bindings: Vec<DependencyBinding>,
        op: PendingOp,
    ) -> Result<Pending, EngineError> {
        // Each apply lease is a unique acquisition. There is at most one creation per
        // logical address per acquisition, including a delete-before-create replacement.
        let operation_id = operation_id(self.target, &self.lease(), &node.addr, &op)?;
        Ok(Pending {
            addr: node.addr.clone(),
            op,
            physical: node.physical.clone(),
            desired_digest: node.desired_digest.clone(),
            desired: node.desired.clone(),
            operation_id,
            deletion: node.deletion,
            deps: node.deps.clone(),
            bindings,
        })
    }
}

pub(crate) struct NodeExecInput<'a, S: StackStatePort + ?Sized> {
    pub(crate) ctx: ExecContext<'a, S>,
    pub(crate) node: &'a ResourceNode,
    pub(crate) action: ChangeAction,
    pub(crate) existing: Option<InventoryItem>,
    pub(crate) inventory: Option<InventoryItem>,
    pub(crate) diff: FieldDiff,
    pub(crate) bindings: Vec<DependencyBinding>,
    pub(crate) detached: bool,
}

fn operation_id(
    target: &StackTarget,
    lease: &Lease,
    addr: &ResourceAddr,
    op: &PendingOp,
) -> Result<super::Digest, EngineError> {
    canonical_json_digest(&(target, lease.acquisition_id(), addr, op))
}

fn failed(addr: &ResourceAddr, error: impl ToString) -> FailedChange {
    FailedChange {
        addr: addr.clone(),
        error: error.to_string(),
    }
}

pub(crate) async fn execute_node_change<S: StackStatePort + ?Sized>(
    input: NodeExecInput<'_, S>,
) -> Result<Result<TaskSuccess, FailedChange>, EngineError> {
    let NodeExecInput {
        ctx,
        node,
        action,
        existing,
        inventory,
        diff,
        bindings,
        detached,
    } = input;
    let driver = ctx.drivers.get(node.addr.kind)?;
    let binding_changed = existing
        .as_ref()
        .is_some_and(|item| item.bindings != bindings);
    // A pure adoption has no service mutation to recover. Claim the exact
    // observed identity with the inventory write, leaving no pending claim
    // behind if the exclusive owner comparison fails.
    if action == ChangeAction::NoOp
        || (action == ChangeAction::Adopt && diff.is_empty() && !binding_changed)
    {
        let Some(old) = existing else {
            return Ok(Err(failed(
                &node.addr,
                "missing physical identity for no-op",
            )));
        };
        let item = InventoryItem {
            context: super::state::publication_context(&node.desired),
            adopted: old.adopted,
            id: old.id,
            physical: node.physical.clone(),
            digest: node.desired_digest.clone(),
            deletion: node.deletion,
            deps: node.deps.clone(),
            bindings,
        };
        let metadata_synced = inventory.as_ref() != Some(&item);
        if metadata_synced {
            ctx.journal(item.clone().committed(node.addr.clone()))
                .await?;
        }
        return Ok(Ok(TaskSuccess {
            applied: (action == ChangeAction::Adopt).then(|| AppliedChange {
                addr: node.addr.clone(),
                action,
                id: Some(item.id.clone()),
            }),
            item,
            metadata_synced,
        }));
    }
    let op = match action {
        ChangeAction::Create => PendingOp::Create,
        ChangeAction::Replace if detached => PendingOp::Create,
        ChangeAction::Update | ChangeAction::Adopt => {
            let Some(old) = existing else {
                return Ok(Err(failed(
                    &node.addr,
                    "missing physical identity for update or adoption",
                )));
            };
            if action == ChangeAction::Update {
                PendingOp::Update { id: old.id }
            } else {
                PendingOp::Adopt { id: old.id }
            }
        }
        ChangeAction::Replace => {
            let Some(old) = existing else {
                return Ok(Err(failed(
                    &node.addr,
                    "missing physical identity for replace",
                )));
            };
            PendingOp::Replace {
                old,
                strategy: driver.replace_strategy(),
            }
        }
        ChangeAction::NoOp | ChangeAction::Delete | ChangeAction::Orphan => {
            return Ok(Err(failed(
                &node.addr,
                "unexpected action for service mutation",
            )));
        }
    };
    let mut pending = ctx.pending(node, bindings, op)?;
    ctx.journal(JournalEntry::Pending(pending.clone())).await?;
    if let PendingOp::Replace {
        old,
        strategy: ReplaceStrategy::DeleteBeforeCreate,
    } = &pending.op
    {
        ctx.checkpoint().await?;
        if let Err(err) = driver
            .delete(&old.probe(node.addr.clone()), &old.id, None, &ctx)
            .await
        {
            return Ok(Err(failed(&node.addr, err)));
        }
        // The former identity must not be used to resolve the forthcoming create.
        ctx.journal(JournalEntry::Removed {
            addr: node.addr.clone(),
        })
        .await?;
        pending = ctx.pending(node, pending.bindings, PendingOp::Create)?;
        ctx.journal(JournalEntry::Pending(pending.clone())).await?;
    }

    ctx.checkpoint().await?;
    let id = match &pending.op {
        PendingOp::Create | PendingOp::Replace { .. } => {
            match driver
                .create(node, &pending.bindings, &pending.operation_id, &ctx)
                .await
            {
                Ok(id) => id,
                Err(source @ super::DriverError::Conflict)
                    if matches!(pending.op, PendingOp::Create) =>
                {
                    return Err(EngineError::Driver {
                        addr: node.addr.clone(),
                        source,
                    });
                }
                Err(err) => return Ok(Err(failed(&node.addr, err))),
            }
        }
        PendingOp::Update { id } | PendingOp::Adopt { id } => {
            if let Err(err) = driver
                .update(
                    node,
                    id,
                    &pending.operation_id,
                    &diff,
                    &pending.bindings,
                    &ctx,
                )
                .await
            {
                return Ok(Err(failed(&node.addr, err)));
            }
            id.clone()
        }
        _ => return Ok(Err(failed(&node.addr, "unexpected pending action"))),
    };
    let mut item = pending.item(id.clone());
    item.adopted |= inventory.is_some_and(|old| old.id == id && old.adopted);
    let entry = match pending.op {
        PendingOp::Replace {
            old,
            strategy: ReplaceStrategy::CreateBeforeDelete,
        } => {
            if old.id == id {
                return Ok(Err(failed(
                    &node.addr,
                    "create-before-delete reused the old identity",
                )));
            }
            JournalEntry::ReplacementCreated {
                addr: node.addr.clone(),
                item: item.clone(),
                old,
            }
        }
        _ => item.clone().committed(node.addr.clone()),
    };
    ctx.journal(entry).await?;
    Ok(Ok(TaskSuccess {
        applied: Some(AppliedChange {
            addr: node.addr.clone(),
            action,
            id: Some(id),
        }),
        item,
        metadata_synced: false,
    }))
}

pub(crate) async fn execute_prune_item<S: StackStatePort + ?Sized>(
    ctx: ExecContext<'_, S>,
    addr: ResourceAddr,
    action: ChangeAction,
    item: InventoryItem,
) -> Result<Result<AppliedChange, FailedChange>, EngineError> {
    let op = match action {
        ChangeAction::Delete => PendingOp::Delete {
            id: item.id.clone(),
        },
        ChangeAction::Orphan => PendingOp::Orphan,
        _ => return Ok(Err(failed(&addr, "invalid prune action"))),
    };
    let probe = item.probe(addr.clone());
    let pending = ctx.pending(&probe, item.bindings.clone(), op)?;
    let operation = pending.operation_id.clone();
    ctx.journal(JournalEntry::Pending(pending)).await?;
    if action == ChangeAction::Delete {
        ctx.checkpoint().await?;
        if let Err(err) = ctx
            .drivers
            .get(addr.kind)?
            .delete(&probe, &item.id, Some(&operation), &ctx)
            .await
        {
            return Ok(Err(failed(&addr, err)));
        }
    }
    ctx.journal(JournalEntry::Removed { addr: addr.clone() })
        .await?;
    Ok(Ok(AppliedChange {
        addr,
        action,
        id: Some(item.id),
    }))
}

pub(crate) async fn execute_retirement<S: StackStatePort + ?Sized>(
    ctx: ExecContext<'_, S>,
    addr: ResourceAddr,
    item: InventoryItem,
) -> Result<Result<AppliedChange, FailedChange>, EngineError> {
    let probe = item.probe(addr.clone());
    let id = item.id;
    // The durable retirement record was written before dependent reconciliation. Check the
    // live lease again immediately before dispatching cleanup, not just at that earlier write.
    ctx.checkpoint().await?;
    if let Err(err) = ctx
        .drivers
        .get(addr.kind)?
        .delete(&probe, &id, None, &ctx)
        .await
    {
        return Ok(Err(failed(&addr, err)));
    }
    ctx.journal(JournalEntry::Retired {
        addr: addr.clone(),
        id: id.clone(),
    })
    .await?;
    Ok(Ok(AppliedChange {
        addr,
        action: ChangeAction::Delete,
        id: Some(id),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::stack_rpc::publication::{Publication, SigningSession};

    #[test]
    fn renewal_keeps_operation_identity_until_reacquisition() -> model::Result<()> {
        let target = StackTarget::new("acme", "orders", "main");
        let addr = ResourceAddr::new(crate::engine::ResourceKind::Queue, "queue");
        let proof = Publication {
            session: SigningSession::verified("key")?,
            account: "acme",
            arn: "role",
            userid: "worker",
            region: "east",
            target: &target,
            destroy: false,
        };
        let id = |secret: &str, sealed: &str, expires_at_ms| -> model::Result<_> {
            let mut l = Lease {
                holder: "one".into(),
                token: secret.repeat(64),
                expires_at_ms,
            };
            l.token = proof.issue(&l, sealed)?;
            operation_id(&target, &l, &addr, &PendingOp::Create).map_err(model::Error::backend)
        };
        let first = id("a", "first", 100)?;
        assert_eq!(first, id("a", "renewed", 200)?);
        assert_ne!(first, id("b", "next", 200)?);
        Ok(())
    }
}
