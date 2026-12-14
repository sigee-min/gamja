//! Strict peer-role queue-scope authorization for `:7000` `/v1/sqs/*` RPCs.

use crate::{
    SqsEngine,
    catalog::{RedriveAllowPolicy, RedrivePolicy},
};
use contracts::{
    authz::arn::normalize_account_to_namespace,
    sqs::{
        SYSTEM_QUEUE_NAMESPACE, SqsRpcRequest, is_function_system_queue, is_system_queue,
        is_system_queue_name, parse_queue_arn, parse_queue_url_parts,
    },
};
use model::{Error, Result};
use pki::{PeerPrincipal, PeerRole};
use std::collections::BTreeMap;

/// Enforce complete bidirectional queue-scope isolation on `:7000` `/v1/sqs/*` RPCs before dispatch.
///
/// - [`PeerRole::GatewayFunction`] may invoke only the minimal operations required by the internal
///   async invocation queue and default DLQ (`CreateQueue`, `GetQueueUrl`, `SetQueueAttributes`,
///   `SendMessage`, `ReceiveMessage`, `DeleteMessage`, `ChangeMessageVisibility`,
///   `StartMessageMoveTask` with explicit source and destination, `PeekMessages`, and
///   `ClaimMessageByCursor`, and `SendRedrivenMessage`), strictly within `(namespace = "_gamja",
///   queue_name = "_gamja.function.*")` and with no cross-queue redrive associations.
///   `SendMessageById` is restricted to the Function async queue.
/// - [`PeerRole::GatewaySqs`] and [`PeerRole::GatewayS3`] are strictly denied access to any
///   reserved system queue (`namespace == "_gamja"` or `queue_name` starting with `"_gamja."`),
///   including across URL, ARN, redrive policy, `ListQueues`, and move-task operations; unresolved
///   or malformed queue references fail closed with [`Error::Unauthorized`].
pub(crate) async fn authorize_sqs_rpc_request(
    engine: &SqsEngine,
    peer: Option<&PeerPrincipal>,
    req: &SqsRpcRequest,
) -> Result<()> {
    let Some(peer) = peer else {
        return Ok(());
    };
    match peer.role {
        PeerRole::GatewayFunction => authorize_gateway_function(req),
        PeerRole::GatewaySqs | PeerRole::GatewayS3 => match req {
            // Only move-task authorization can resolve tenant scope through the catalog.
            SqsRpcRequest::StartMessageMoveTask(_) | SqsRpcRequest::CancelMessageMoveTask(_) => {
                engine
                    .storage_operation(req.clone(), |engine, req| {
                        Ok(authorize_tenant_gateway(engine, &req))
                    })
                    .await
                    .map_err(|_| Error::Unauthorized)?
            }
            _ => authorize_tenant_gateway(engine, req),
        },
        PeerRole::Agent | PeerRole::Controller => Ok(()),
        _ => Err(Error::Unauthorized),
    }
}

fn normalize_ns(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        "root".to_owned()
    } else {
        normalize_account_to_namespace(trimmed).to_owned()
    }
}

fn effective_get_queue_url_ns(namespace: &str, owner: Option<&str>) -> String {
    match owner.map(str::trim).filter(|s| !s.is_empty()) {
        Some(owner) => normalize_ns(owner),
        None => normalize_ns(namespace),
    }
}

fn parse_url_identity(queue_url: &str) -> Result<(String, String)> {
    parse_queue_url_parts(queue_url, "root").map_err(|_| Error::Unauthorized)
}

fn parse_arn_identity(arn: &str) -> Result<(String, String)> {
    parse_queue_arn(arn)
        .map(|(_, ns, name)| (ns, name))
        .map_err(|_| Error::Unauthorized)
}

fn extract_redrive_targets(attrs: &BTreeMap<String, String>) -> Result<Vec<(String, String)>> {
    let mut targets = Vec::new();
    if let Some(raw) = attrs.get("RedrivePolicy")
        && !raw.trim().is_empty()
    {
        let rp: RedrivePolicy = serde_json::from_str(raw).map_err(|_| Error::Unauthorized)?;
        targets.push(parse_arn_identity(&rp.dead_letter_target_arn)?);
    }
    if let Some(raw) = attrs.get("RedriveAllowPolicy")
        && !raw.trim().is_empty()
    {
        let rap: RedriveAllowPolicy = serde_json::from_str(raw).map_err(|_| Error::Unauthorized)?;
        for arn in &rap.source_queue_arns {
            targets.push(parse_arn_identity(arn)?);
        }
    }
    Ok(targets)
}

fn require_function_queue(ns: &str, queue_name: &str) -> Result<()> {
    if is_function_system_queue(ns, queue_name) {
        Ok(())
    } else {
        Err(Error::Unauthorized)
    }
}

fn require_tenant_queue(ns: &str, queue_name: &str) -> Result<()> {
    if is_system_queue(ns, queue_name) {
        Err(Error::Unauthorized)
    } else {
        Ok(())
    }
}

fn authorize_gateway_function(req: &SqsRpcRequest) -> Result<()> {
    match req {
        SqsRpcRequest::CreateQueue(r) => {
            require_function_queue(&normalize_ns(&r.namespace), &r.queue_name)?;
            for (assoc_ns, assoc_name) in extract_redrive_targets(&r.attributes)? {
                require_function_queue(&assoc_ns, &assoc_name)?;
            }
            Ok(())
        }
        SqsRpcRequest::GetQueueUrl(r) => {
            let ns =
                effective_get_queue_url_ns(&r.namespace, r.queue_owner_aws_account_id.as_deref());
            require_function_queue(&ns, &r.queue_name)
        }
        SqsRpcRequest::SendMessage(r) => {
            let (ns, name) = parse_url_identity(&r.queue_url)?;
            require_function_queue(&ns, &name)
        }
        SqsRpcRequest::SendMessageById(r) => {
            let (ns, name) = parse_url_identity(&r.message.queue_url)?;
            if ns == SYSTEM_QUEUE_NAMESPACE && name == contracts::sqs::FUNCTION_ASYNC_QUEUE_NAME {
                Ok(())
            } else {
                Err(Error::Unauthorized)
            }
        }
        SqsRpcRequest::ReceiveMessage(r) => {
            let (ns, name) = parse_url_identity(&r.queue_url)?;
            require_function_queue(&ns, &name)
        }
        SqsRpcRequest::DeleteMessage(r) => {
            let (ns, name) = parse_url_identity(&r.queue_url)?;
            require_function_queue(&ns, &name)
        }
        SqsRpcRequest::ChangeMessageVisibility(r) => {
            let (ns, name) = parse_url_identity(&r.queue_url)?;
            require_function_queue(&ns, &name)
        }
        SqsRpcRequest::StartMessageMoveTask(r) => {
            let (src_ns, src_name) = parse_arn_identity(&r.source_arn)?;
            require_function_queue(&src_ns, &src_name)?;
            let dest_arn = r.destination_arn.as_deref().ok_or(Error::Unauthorized)?;
            let (dst_ns, dst_name) = parse_arn_identity(dest_arn)?;
            require_function_queue(&dst_ns, &dst_name)
        }
        SqsRpcRequest::SetQueueAttributes(r) => {
            let (ns, name) = parse_url_identity(&r.queue_url)?;
            require_function_queue(&ns, &name)?;
            for (assoc_ns, assoc_name) in extract_redrive_targets(&r.attributes)? {
                require_function_queue(&assoc_ns, &assoc_name)?;
            }
            Ok(())
        }
        SqsRpcRequest::PeekMessages(r) => {
            let (ns, name) = parse_url_identity(&r.queue_url)?;
            require_function_queue(&ns, &name)
        }
        SqsRpcRequest::ClaimMessageByCursor(r) => {
            let (ns, name) = parse_url_identity(&r.queue_url)?;
            require_function_queue(&ns, &name)
        }
        SqsRpcRequest::SendRedrivenMessage(r) => {
            let (src_ns, src_name) = parse_url_identity(&r.source_queue_url)?;
            require_function_queue(&src_ns, &src_name)?;
            let (dst_ns, dst_name) = parse_url_identity(&r.message.queue_url)?;
            require_function_queue(&dst_ns, &dst_name)
        }
        SqsRpcRequest::DeleteQueue(_)
        | SqsRpcRequest::GetQueueAttributes(_)
        | SqsRpcRequest::ListQueues(_)
        | SqsRpcRequest::PurgeQueue(_)
        | SqsRpcRequest::SendMessageBatch(_)
        | SqsRpcRequest::DeleteMessageBatch(_)
        | SqsRpcRequest::ChangeMessageVisibilityBatch(_)
        | SqsRpcRequest::AddPermission(_)
        | SqsRpcRequest::RemovePermission(_)
        | SqsRpcRequest::TagQueue(_)
        | SqsRpcRequest::UntagQueue(_)
        | SqsRpcRequest::ListQueueTags(_)
        | SqsRpcRequest::ListDeadLetterSourceQueues(_)
        | SqsRpcRequest::CancelMessageMoveTask(_)
        | SqsRpcRequest::ListMessageMoveTasks(_)
        | SqsRpcRequest::GetQueueAuthzInfo { .. } => Err(Error::Unauthorized),
    }
}

pub(crate) fn authorize_tenant_gateway(engine: &SqsEngine, req: &SqsRpcRequest) -> Result<()> {
    match req {
        SqsRpcRequest::CreateQueue(r) => {
            require_tenant_queue(&normalize_ns(&r.namespace), &r.queue_name)?;
            for (assoc_ns, assoc_name) in extract_redrive_targets(&r.attributes)? {
                require_tenant_queue(&assoc_ns, &assoc_name)?;
            }
            Ok(())
        }
        SqsRpcRequest::GetQueueUrl(r) => {
            let ns =
                effective_get_queue_url_ns(&r.namespace, r.queue_owner_aws_account_id.as_deref());
            require_tenant_queue(&ns, &r.queue_name)
        }
        SqsRpcRequest::ListQueues(r) => {
            if normalize_ns(&r.namespace) == SYSTEM_QUEUE_NAMESPACE {
                return Err(Error::Unauthorized);
            }
            if r.queue_name_prefix
                .as_deref()
                .is_some_and(is_system_queue_name)
            {
                return Err(Error::Unauthorized);
            }
            Ok(())
        }
        SqsRpcRequest::SetQueueAttributes(r) => {
            let (ns, name) = parse_url_identity(&r.queue_url)?;
            require_tenant_queue(&ns, &name)?;
            for (assoc_ns, assoc_name) in extract_redrive_targets(&r.attributes)? {
                require_tenant_queue(&assoc_ns, &assoc_name)?;
            }
            Ok(())
        }
        SqsRpcRequest::DeleteQueue(r) => check_tenant_url(&r.queue_url),
        SqsRpcRequest::GetQueueAttributes(r) => check_tenant_url(&r.queue_url),
        SqsRpcRequest::PurgeQueue(r) => check_tenant_url(&r.queue_url),
        SqsRpcRequest::SendMessage(r) => check_tenant_url(&r.queue_url),
        SqsRpcRequest::SendMessageBatch(r) => check_tenant_url(&r.queue_url),
        SqsRpcRequest::ReceiveMessage(r) => check_tenant_url(&r.queue_url),
        SqsRpcRequest::DeleteMessage(r) => check_tenant_url(&r.queue_url),
        SqsRpcRequest::DeleteMessageBatch(r) => check_tenant_url(&r.queue_url),
        SqsRpcRequest::ChangeMessageVisibility(r) => check_tenant_url(&r.queue_url),
        SqsRpcRequest::ChangeMessageVisibilityBatch(r) => check_tenant_url(&r.queue_url),
        SqsRpcRequest::AddPermission(r) => check_tenant_url(&r.queue_url),
        SqsRpcRequest::RemovePermission(r) => check_tenant_url(&r.queue_url),
        SqsRpcRequest::TagQueue(r) => check_tenant_url(&r.queue_url),
        SqsRpcRequest::UntagQueue(r) => check_tenant_url(&r.queue_url),
        SqsRpcRequest::ListQueueTags(r) => check_tenant_url(&r.queue_url),
        SqsRpcRequest::ListDeadLetterSourceQueues(r) => check_tenant_url(&r.queue_url),
        SqsRpcRequest::GetQueueAuthzInfo { queue_url } => check_tenant_url(queue_url),
        SqsRpcRequest::StartMessageMoveTask(r) => {
            let (src_ns, src_name) = parse_arn_identity(&r.source_arn)?;
            require_tenant_queue(&src_ns, &src_name)?;
            if let Some(dest_arn) = &r.destination_arn {
                let (dst_ns, dst_name) = parse_arn_identity(dest_arn)?;
                require_tenant_queue(&dst_ns, &dst_name)?;
            } else {
                let (fallback_urls, _) = engine
                    .catalog
                    .list_dlq_source_queues(&r.source_arn, None, Some(10))
                    .map_err(|_| Error::Unauthorized)?;
                for url in &fallback_urls {
                    check_tenant_url(url)?;
                }
            }
            Ok(())
        }
        SqsRpcRequest::ListMessageMoveTasks(r) => {
            let (src_ns, src_name) = parse_arn_identity(&r.source_arn)?;
            require_tenant_queue(&src_ns, &src_name)
        }
        SqsRpcRequest::CancelMessageMoveTask(r) => {
            let Some((_, info)) = engine
                .catalog
                .get_move_task_by_handle(&r.task_handle)
                .map_err(|_| Error::Unauthorized)?
            else {
                return Err(Error::Unauthorized);
            };
            let (src_ns, src_name) = parse_arn_identity(&info.source_arn)?;
            require_tenant_queue(&src_ns, &src_name)?;
            if let Some(dest_arn) = &info.destination_arn {
                let (dst_ns, dst_name) = parse_arn_identity(dest_arn)?;
                require_tenant_queue(&dst_ns, &dst_name)?;
            }
            Ok(())
        }
        SqsRpcRequest::PeekMessages(_)
        | SqsRpcRequest::ClaimMessageByCursor(_)
        | SqsRpcRequest::SendRedrivenMessage(_)
        | SqsRpcRequest::SendMessageById(_) => Err(Error::Unauthorized),
    }
}

fn check_tenant_url(queue_url: &str) -> Result<()> {
    let (ns, name) = parse_url_identity(queue_url)?;
    require_tenant_queue(&ns, &name)
}
