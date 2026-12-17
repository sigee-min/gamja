//! Caller-bound SQS authorization: binds the authenticated caller namespace into the decoded
//! request, then derives the single IAM action and canonical queue resource ARN from that bound
//! request, so the authorized resource is exactly the one backend execution operates on.

use crate::sqs::auth_sigv4::SqsAuthContext;
use contracts::{
    authz::arn::normalize_account_to_namespace,
    sqs::{
        SqsError, SqsErrorCode, SqsPort, SqsResult, SqsRpcRequest, parse_queue_arn,
        parse_queue_url_parts, queue_gamja_arn,
    },
};
use gateway_kit::security::FrontDoorTransport;

/// Namespace the SQS backend resolves for a bare `QueueUrl` / empty owner (see `crates/sqs`).
const BACKEND_DEFAULT_NAMESPACE: &str = "root";

/// Bind the authenticated caller namespace (`None` for anonymous callers) into namespace-scoped requests. Wire decoders emit
/// these requests unbound; anonymous callers own no namespace and are denied fail-closed.
pub(crate) fn bind_caller_namespace(
    mut req: SqsRpcRequest,
    caller_ns: Option<&str>,
) -> SqsResult<SqsRpcRequest> {
    let slot = match &mut req {
        SqsRpcRequest::CreateQueue(r) => &mut r.namespace,
        SqsRpcRequest::GetQueueUrl(r) => &mut r.namespace,
        SqsRpcRequest::ListQueues(r) => &mut r.namespace,
        _ => return Ok(req),
    };
    let namespace = caller_ns.ok_or_else(|| {
        SqsError::access_denied("anonymous callers cannot address a caller namespace")
    })?;
    namespace.clone_into(slot);
    Ok(req)
}

/// Build the authorization context for a caller-bound request: the canonical queue ARN of the
/// effective target queue plus its resource policy. Authenticated callers naming a queue in
/// another namespace are denied fail-closed.
pub(crate) async fn authz_context(
    backend: &dyn SqsPort,
    region: &str,
    req: &SqsRpcRequest,
    caller_ns: Option<&str>,
    transport: FrontDoorTransport,
) -> SqsResult<SqsAuthContext> {
    let mut ctx = SqsAuthContext {
        resource_arn: "*".to_owned(),
        source_ip: transport.source_ip,
        secure_transport: transport.secure_transport,
        ..Default::default()
    };
    let target = match req {
        SqsRpcRequest::CreateQueue(r) => Some((r.namespace.clone(), r.queue_name.clone())),
        SqsRpcRequest::GetQueueUrl(r) => Some((
            get_queue_url_namespace(&r.namespace, r.queue_owner_aws_account_id.as_deref()),
            r.queue_name.clone(),
        )),
        SqsRpcRequest::StartMessageMoveTask(r) => {
            // The move writes into the destination queue: it must sit in the caller namespace too.
            if let Some(destination_arn) = r.destination_arn.as_deref() {
                ensure_caller_namespace(caller_ns, &arn_target(destination_arn)?.0)?;
            }
            Some(arn_target(&r.source_arn)?)
        }
        SqsRpcRequest::ListMessageMoveTasks(r) => Some(arn_target(&r.source_arn)?),
        _ => match req.queue_url() {
            Some(url) => Some(match backend.get_queue_authz_info(url).await {
                Ok(info) => {
                    let target = arn_target(&info.queue_arn)?;
                    ctx.resource_policy_json = info.policy_json;
                    ctx.resource_policy_namespace = Some(info.namespace);
                    target
                }
                Err(err) if err.code == SqsErrorCode::NonExistentQueue => {
                    parse_queue_url_parts(url, BACKEND_DEFAULT_NAMESPACE)?
                }
                Err(err) => return Err(err),
            }),
            None => None,
        },
    };
    if let Some((namespace, queue_name)) = target {
        ensure_caller_namespace(caller_ns, &namespace)?;
        ctx.resource_arn = queue_gamja_arn(region, &namespace, &queue_name);
    }
    Ok(ctx)
}

/// Deny fail-closed when an authenticated caller targets a queue outside its own namespace.
fn ensure_caller_namespace(caller_ns: Option<&str>, namespace: &str) -> SqsResult<()> {
    match caller_ns {
        Some(caller_ns) if caller_ns != namespace => Err(SqsError::access_denied(
            "cross-namespace SQS queue access is not allowed",
        )),
        _ => Ok(()),
    }
}

/// Effective `GetQueueUrl` namespace, mirroring backend resolution: owner account, else caller.
fn get_queue_url_namespace(namespace: &str, owner: Option<&str>) -> String {
    match owner.map(str::trim).filter(|s| !s.is_empty()) {
        Some(owner) => normalize_account_to_namespace(owner).to_owned(),
        None => namespace.to_owned(),
    }
}

fn arn_target(arn: &str) -> SqsResult<(String, String)> {
    parse_queue_arn(arn).map(|(_, namespace, queue_name)| (namespace, queue_name))
}
