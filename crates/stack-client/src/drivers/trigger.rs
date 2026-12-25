//! Event trigger driver dispatch: Event Source Mappings (SQS, TableStream, Schedule)
//! and S3 bucket notification rules with CAS/version preconditions.

mod esm;
mod s3;
mod s3_xml;
mod spec;

use super::{Data, Result, failed, function, invalid};
use serde_json::Value;
use spec::Route;
pub(super) use spec::diff;
use stack::engine::{
    DeletionPolicy, DependencyBinding, DeploymentRecord, Digest, Live, MutationFence, PhysicalId,
    ResourceKind, ResourceNode, Review, StateError, canonical_json_digest,
};

pub(crate) fn check_destroy(record: &DeploymentRecord) -> std::result::Result<(), StateError> {
    let has_s3_trigger = record
        .inventory()
        .iter()
        .any(|(a, item)| a.kind == ResourceKind::Trigger && item.context["kind"] == "s3")
        || record.pending().iter().any(|(a, p)| {
            a.kind == ResourceKind::Trigger && p.desired["source"].get("s3").is_some()
        })
        || record
            .retiring()
            .iter()
            .any(|((a, _), r)| a.kind == ResourceKind::Trigger && r.old.context["kind"] == "s3");
    if has_s3_trigger {
        return Err(StateError::Storage("Remove S3 triggers from the spec and apply before destroying this stack. Notification updates are rejected under destroy.".into()));
    }
    Ok(())
}

pub(super) async fn review(
    data: &Data,
    node: &ResourceNode,
    id: Option<&PhysicalId>,
    review: &mut Review<'_>,
) -> Result<Live> {
    let fence = review.fence.ok_or_else(invalid)?;
    let route = spec::route(node, id);
    let (mut live, fn_name) = match route {
        Route::S3 => s3::review(data, node, id, review, fence).await?,
        Route::Esm => esm::review(data, node, id, review, fence).await?,
    };
    if let (Some(name), Live::Present { bindings, .. }) = (fn_name, &mut live)
        && let Some(fn_addr) = review.record.and_then(|r| {
            r.inventory()
                .iter()
                .find(|(a, i)| a.kind == ResourceKind::Function && i.physical.0 == name)
                .map(|(a, _)| a.clone())
        })
    {
        let probe = ResourceNode::new(
            fn_addr.clone(),
            name,
            Value::Null,
            vec![],
            DeletionPolicy::Delete,
            false,
        )
        .map_err(failed)?;
        if let Some(row) = function::observe(data, &probe, None, fence).await? {
            let binding = DependencyBinding {
                addr: fn_addr,
                id: row.instance_id.into(),
            };
            match route {
                Route::S3 => bindings.push(binding),
                Route::Esm => bindings.insert(0, binding),
            }
        }
    }
    Ok(live)
}

pub(super) async fn create(
    data: &Data,
    node: &ResourceNode,
    bindings: &[DependencyBinding],
    operation: &Digest,
    fence: &dyn MutationFence,
) -> Result<PhysicalId> {
    match spec::route(node, None) {
        Route::S3 => s3::write(data, node, None, bindings, false, operation, fence).await,
        Route::Esm => esm::mutate(data, node, None, bindings, operation, fence).await,
    }
}

pub(super) async fn recover_create(
    data: &Data,
    node: &ResourceNode,
    operation: &Digest,
    bindings: &[DependencyBinding],
    fence: &dyn MutationFence,
) -> Result<Live> {
    match spec::route(node, None) {
        Route::S3 => s3::recover_create(data, node, bindings, fence).await,
        Route::Esm => esm::recover_create(data, node, operation, bindings, fence).await,
    }
}

pub(super) async fn update(
    data: &Data,
    node: &ResourceNode,
    id: &PhysicalId,
    operation: &Digest,
    bindings: &[DependencyBinding],
    fence: &dyn MutationFence,
) -> Result<()> {
    match spec::route(node, Some(id)) {
        Route::S3 => s3::write(data, node, Some(id), bindings, false, operation, fence).await?,
        Route::Esm => esm::mutate(data, node, Some(id), bindings, operation, fence).await?,
    };
    Ok(())
}

pub(super) async fn delete(
    data: &Data,
    node: &ResourceNode,
    id: &PhysicalId,
    operation: Option<&Digest>,
    fence: &dyn MutationFence,
) -> Result<()> {
    let op = canonical_json_digest(&(
        fence.target(),
        fence.lease().acquisition_id(),
        &node.addr,
        "delete",
        id,
    ))
    .map_err(failed)?;
    let op = operation.unwrap_or(&op);
    match spec::route(node, Some(id)) {
        Route::S3 => {
            s3::write(data, node, Some(id), &[], true, op, fence).await?;
            Ok(())
        }
        Route::Esm => esm::delete(data, node, id, op, fence).await,
    }
}
