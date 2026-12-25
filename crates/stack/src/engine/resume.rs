//! Read-only recovery projection of journaled operations. No mutation occurs before validation.

use crate::engine::driver::DriverRegistry;
use crate::engine::error::EngineError;
use crate::engine::state::{DeploymentRecord, JournalEntry, Pending, PendingOp};
use crate::engine::types::{Live, PhysicalId, ReplaceStrategy, ResourceNode};
use std::borrow::Cow;

pub(crate) struct Recovery<'a> {
    pub(crate) record: Cow<'a, DeploymentRecord>,
    pub(crate) entries: Vec<JournalEntry>,
}

/// Both public planning and apply project precisely the same recovery transitions. Only
/// apply, after validating the resulting digest and errors, persists these transitions.
pub(crate) async fn project_pending<'a>(
    record: &'a DeploymentRecord,
    drivers: &DriverRegistry,
    fence: Option<&dyn super::MutationFence>,
) -> Result<Recovery<'a>, EngineError> {
    // Copy the record only when a journal transition or a rebound row changes it.
    let mut projected = Cow::Borrowed(record);
    let mut entries = Vec::new();
    let names = std::cell::LazyCell::new(|| super::state::binding_names(record.inventory()));
    for pending in record.pending().values() {
        // Keep the signed disable in the cleanup wave, after validation, including on reviewed retries.
        if matches!(pending.op, PendingOp::DisableRetain { .. }) {
            continue;
        }
        let entry = resolve_one(pending, record, drivers, fence, &names).await?;
        projected.to_mut().apply_journal(entry.clone())?;
        entries.push(entry);
    }
    // Defer changes until the ordered pass releases its borrow of the rows.
    let start = entries.len();
    let mut rebound = Vec::new();
    for (key, row) in projected.retiring() {
        let probe = row.old.probe(row.addr.clone());
        let (live, prepared) =
            describe(&probe, &row.old.id, drivers, record, &names, fence).await?;
        match live {
            Live::Absent => entries.push(JournalEntry::Retired {
                addr: probe.addr,
                id: row.old.id.clone(),
            }),
            Live::Present { bindings, .. } => {
                let context = prepared
                    .filter(|_| row.addr.kind == super::ResourceKind::AutoIndex)
                    .map(|n| n.desired["publication"].clone());
                if context.is_some() || bindings != row.old.bindings {
                    rebound.push((key.clone(), bindings, context));
                }
            }
        }
    }
    for (key, bindings, context) in rebound {
        projected
            .to_mut()
            .rebind_retirement(&key, bindings, context);
    }
    for entry in &entries[start..] {
        projected.to_mut().apply_journal(entry.clone())?;
    }
    Ok(Recovery {
        record: projected,
        entries,
    })
}

async fn describe(
    node: &ResourceNode,
    id: &PhysicalId,
    drivers: &DriverRegistry,
    record: &DeploymentRecord,
    names: &super::state::BindingNames<'_>,
    fence: Option<&dyn super::MutationFence>,
) -> Result<(Live, Option<ResourceNode>), EngineError> {
    let mut review = super::Review {
        fence,
        record: Some(record),
        prepared: None,
    };
    let mut live = drivers
        .get(node.addr.kind)?
        .describe(node, Some(id), &mut review)
        .await
        .map_err(|source| EngineError::Driver {
            addr: node.addr.clone(),
            source,
        })?;
    if let Live::Present { id: actual, .. } = &live
        && actual != id
    {
        return Err(EngineError::Driver {
            addr: node.addr.clone(),
            source: crate::engine::error::DriverError::failed(
                "exact identity lookup returned a different ID",
            ),
        });
    }
    live.normalize_bindings(names);
    Ok((live, review.prepared))
}

pub(super) async fn resolve_one(
    pending: &Pending,
    record: &DeploymentRecord,
    drivers: &DriverRegistry,
    fence: Option<&dyn super::MutationFence>,
    names: &super::state::BindingNames<'_>,
) -> Result<JournalEntry, EngineError> {
    let removed = || JournalEntry::Removed {
        addr: pending.addr.clone(),
    };
    if pending.addr.kind == super::ResourceKind::AutoIndex
        && !matches!(&pending.op, PendingOp::Create | PendingOp::Replace { .. })
        && !matches!(&pending.op, PendingOp::Update { id }
            if record.inventory().get(&pending.addr).is_some_and(|i|
                i.id == *id && i.physical == pending.physical && i.bindings == pending.bindings))
    {
        return Err(EngineError::Driver {
            addr: pending.addr.clone(),
            source: super::DriverError::Conflict,
        });
    }
    // Orphan is solely a state transition; it requires no service driver.
    if pending.op == PendingOp::Orphan {
        return Ok(removed());
    }
    let probe = pending.node();
    let driver = drivers.get(pending.addr.kind)?;
    let recover_create = || async {
        if fence.is_none() && driver.recovery_requires_lease() {
            return Err(EngineError::ApplyRequired(pending.addr.clone()));
        }
        let mut live = driver
            .recover_create(&probe, &pending.operation_id, &pending.bindings, fence)
            .await
            .map_err(|source| EngineError::Driver {
                addr: pending.addr.clone(),
                source,
            })?;
        live.normalize_bindings(names);
        Ok::<_, EngineError>(live)
    };
    match &pending.op {
        PendingOp::Create => match recover_create().await? {
            Live::Present { id, bindings, .. } => {
                let mut item = pending.item(id);
                item.bindings = bindings;
                Ok(item.committed(pending.addr.clone()))
            }
            Live::Absent => Ok(removed()),
        },
        PendingOp::Update { id } | PendingOp::Adopt { id } => {
            match describe(&probe, id, drivers, record, names, fence).await?.0 {
                Live::Present {
                    id,
                    observed,
                    bindings,
                    ..
                } => {
                    let mut item = pending.item(id);
                    item.adopted |= record
                        .inventory()
                        .get(&pending.addr)
                        .is_some_and(|old| old.id == item.id && old.adopted);
                    if !driver.diff(&probe, &observed).is_empty() || bindings != pending.bindings {
                        let old = record
                            .inventory()
                            .get(&pending.addr)
                            .filter(|i| i.id == item.id);
                        item.digest = old.map(|i| i.digest.clone()).unwrap_or_default();
                        item.context = old.map(|i| i.context.clone()).unwrap_or_default();
                    }
                    item.bindings = bindings;
                    Ok(item.committed(pending.addr.clone()))
                }
                Live::Absent => Ok(removed()),
            }
        }
        PendingOp::Delete { .. } if driver.replay_pending_delete() => {
            Err(EngineError::ApplyRequired(pending.addr.clone()))
        }
        PendingOp::Delete { id } => {
            match describe(&probe, id, drivers, record, names, fence).await?.0 {
                Live::Absent => Ok(removed()),
                Live::Present { .. } => Ok(record
                    .inventory()
                    .get(&pending.addr)
                    .cloned()
                    .unwrap_or_else(|| pending.item(id.clone()))
                    .committed(pending.addr.clone())),
            }
        }
        PendingOp::Replace { old, strategy } => {
            if *strategy == ReplaceStrategy::CreateBeforeDelete
                && let Live::Present { id, bindings, .. } = recover_create().await?
            {
                if id == old.id {
                    return Err(EngineError::Driver {
                        addr: pending.addr.clone(),
                        source: crate::engine::error::DriverError::failed(
                            "replacement creation returned the superseded identity",
                        ),
                    });
                }
                let mut item = pending.item(id);
                item.bindings = bindings;
                return Ok(JournalEntry::ReplacementCreated {
                    addr: pending.addr.clone(),
                    item,
                    old: old.clone(),
                });
            }
            // A failed or interrupted delete-before-create retains old ownership if the
            // exact old identity is still present. The next plan can retry the replacement.
            match describe(
                &old.probe(pending.addr.clone()),
                &old.id,
                drivers,
                record,
                names,
                fence,
            )
            .await?
            .0
            {
                Live::Present { .. } => Ok(old.clone().committed(pending.addr.clone())),
                Live::Absent => Ok(removed()),
            }
        }
        PendingOp::DisableRetain { .. } => Err(EngineError::ApplyRequired(pending.addr.clone())),
        PendingOp::Orphan => Ok(removed()),
    }
}
