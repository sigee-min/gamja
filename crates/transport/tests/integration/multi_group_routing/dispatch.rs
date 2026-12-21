use super::recorders::RecordingGroupState;
use bytes::Bytes;
use contracts::{
    auto_rag::{
        AutoRagPolicy, AutoRagStatusReply,
        rpc::{
            AutoRagQueueStats, AutoRagRpcReq, AutoRagRpcResp, MAX_AUTORAG_STATUS_BATCH,
            decode_autorag_rpc_req, encode_autorag_rpc_resp,
        },
    },
    branch::{BranchRef, BranchStatus},
    branch_rpc::{
        BranchRpcReq, BranchRpcResp, PATH_BRANCH_CALL, decode_branch_rpc_req,
        encode_branch_rpc_resp,
    },
    projection_rpc::{
        MountedProjection, PATH_PROJECTION_READ, PATH_PROJECTION_WRITE, ProjectionRpcReq,
        ProjectionRpcResp, decode_projection_rpc_req, encode_projection_rpc_resp,
    },
    sqs::{
        CreateQueueResp, ExecutionAdmission, GetQueueAttributesResp, GetQueueUrlResp,
        ListQueuesResp, QueueAuthzInfo, SendMessageResp, SqsError, SqsOperation, SqsRpcRequest,
        SqsRpcResponse, decode_rpc_request, encode_rpc_response,
    },
    unified_view::ProjectionRef,
};
use model::{Error, Result};
use std::{
    collections::BTreeMap,
    sync::{Arc, atomic::Ordering},
};
use transport::{
    CustomRouteFuture, CustomRouteHandler, ExtensionContext, ExtensionRbacPolicy, ExtensionRoute,
    MultiplexRouter, RpcServiceExtension,
    ext_rpc::{PATH_AUTORAG_ADMIN, PATH_AUTORAG_EVENT, PATH_AUTORAG_READ},
};

struct SyncFnHandler<F>(F);

impl<F> CustomRouteHandler for SyncFnHandler<F>
where
    F: Fn(&[u8]) -> Result<Vec<u8>> + Send + Sync + 'static,
{
    fn handle(&self, ctx: ExtensionContext) -> CustomRouteFuture {
        let out = (self.0)(&ctx.body).map(Bytes::from);
        Box::pin(async move { out })
    }
}

fn register_routes<'a>(
    router: &mut MultiplexRouter,
    paths: impl IntoIterator<Item = &'a str>,
    handler: impl Fn(&[u8]) -> Result<Vec<u8>> + Send + Sync + 'static,
) -> Result<()> {
    let handler: Arc<dyn CustomRouteHandler> = Arc::new(SyncFnHandler(handler));
    for path in paths {
        router.register(ExtensionRoute::new(
            path,
            ExtensionRbacPolicy::AnyAuthenticatedPeer,
            Arc::clone(&handler),
        ))?;
    }
    Ok(())
}

fn register_sqs(
    router: &mut MultiplexRouter,
    tag: &'static str,
    state: Arc<RecordingGroupState>,
) -> Result<()> {
    let paths = [
        SqsOperation::CreateQueue,
        SqsOperation::GetQueueUrl,
        SqsOperation::GetQueueAttributes,
        SqsOperation::ListQueues,
        SqsOperation::SendMessage,
        SqsOperation::SendMessageBatch,
        SqsOperation::ChangeMessageVisibility,
        SqsOperation::GetQueueAuthzInfo,
    ]
    .map(SqsOperation::rpc_path);
    register_routes(router, paths, move |body| {
        state.sqs_frames.lock().push(body.to_vec());
        let req = decode_rpc_request(body)?;
        let mut queues = state.sqs_queues.lock();
        let missing = || SqsRpcResponse::SqsErr(SqsError::non_existent_queue());
        let url_for = |ns: &str, name: &str| format!("https://sqs.local/{ns}/{name}");
        let resp = match req {
            SqsRpcRequest::CreateQueue(r) => {
                let url = url_for(&r.namespace, &r.queue_name);
                let arn = format!("arn:aws:sqs:us-east-1:{}:{}", r.namespace, r.queue_name);
                queues.insert(url.clone(), arn.clone());
                SqsRpcResponse::CreateQueue(CreateQueueResp {
                    queue_url: url,
                    queue_arn: arn,
                })
            }
            SqsRpcRequest::GetQueueUrl(r) => {
                let url = url_for(&r.namespace, &r.queue_name);
                if queues.contains_key(&url) {
                    SqsRpcResponse::GetQueueUrl(GetQueueUrlResp { queue_url: url })
                } else {
                    missing()
                }
            }
            SqsRpcRequest::GetQueueAttributes(r) => {
                if queues.contains_key(&r.queue_url) {
                    SqsRpcResponse::GetQueueAttributes(GetQueueAttributesResp {
                        generation: 1,
                        revision: 1,
                        attributes: BTreeMap::from([("GroupTag".into(), tag.into())]),
                    })
                } else {
                    missing()
                }
            }
            SqsRpcRequest::SendMessage(r) => {
                if queues.contains_key(&r.queue_url) {
                    SqsRpcResponse::SendMessage(SendMessageResp {
                        message_id: format!("msg-{tag}"),
                        md5_of_message_body: "0".repeat(32),
                        ..Default::default()
                    })
                } else {
                    missing()
                }
            }
            SqsRpcRequest::SendMessageBatch(_) => {
                SqsRpcResponse::SendMessageBatch(Default::default())
            }
            SqsRpcRequest::ChangeMessageVisibility(r) if r.execution.is_some() => {
                SqsRpcResponse::ExecutionAdmitted(ExecutionAdmission {
                    ordinal: 1,
                    first_ms: 1,
                    last_ms: 1,
                    receipt_gen: 2,
                })
            }
            SqsRpcRequest::GetQueueAuthzInfo { queue_url } => {
                SqsRpcResponse::GetQueueAuthzInfo(QueueAuthzInfo {
                    queue_arn: queues.get(&queue_url).cloned().unwrap_or_default(),
                    namespace: "root".into(),
                    policy_json: None,
                })
            }
            SqsRpcRequest::ListQueues(r) => state.sqs_list_script.lock().pop_front().map_or_else(
                || {
                    let (lim, ns) = (
                        r.max_results.unwrap_or(1000) as usize,
                        format!("https://sqs.local/{}/", r.namespace),
                    );
                    let pfx = r.queue_name_prefix.as_deref().unwrap_or("");
                    let mut urls: Vec<_> = queues
                        .keys()
                        .filter(|u| {
                            u.strip_prefix(&ns).is_some_and(|n| {
                                n.starts_with(pfx) && r.next_token.as_deref().is_none_or(|a| n > a)
                            })
                        })
                        .cloned()
                        .collect();
                    let more = urls.len() > lim;
                    urls.truncate(lim);
                    let next_token = (r.max_results.is_some() && more)
                        .then(|| urls.last()?.strip_prefix(&ns).map(str::to_owned))
                        .flatten();
                    SqsRpcResponse::ListQueues(ListQueuesResp {
                        queue_urls: urls,
                        next_token,
                    })
                },
                |s| s.map_or_else(SqsRpcResponse::SqsErr, SqsRpcResponse::ListQueues),
            ),
            _ => SqsRpcResponse::Ack,
        };
        drop(queues);
        encode_rpc_response(&resp)
    })
}

fn register_branch(router: &mut MultiplexRouter, state: Arc<RecordingGroupState>) -> Result<()> {
    register_routes(router, [PATH_BRANCH_CALL], move |body| {
        let req = decode_branch_rpc_req(body)?;
        let mut branches = state.branches.lock();
        let resp = match req {
            BranchRpcReq::CreateBranch(r) => {
                let bref = BranchRef {
                    branch_id: r.branch_id.clone(),
                    parent_branch: r.parent_branch,
                    scope: r.scope,
                    base_generation: 1,
                    base_timestamp_ms: 1,
                    created_at_ms: 1,
                    overlay_key_count: 0,
                    status: BranchStatus::Active,
                    owner: r.owner,
                };
                branches.insert(r.branch_id, bref.clone());
                BranchRpcResp::CreatedBranch(bref)
            }
            BranchRpcReq::GetBranch(id) => BranchRpcResp::Branch(branches.get(&id).cloned()),
            BranchRpcReq::ListBranches { .. } => {
                BranchRpcResp::Branches(branches.values().cloned().collect())
            }
            _ => BranchRpcResp::Unit,
        };
        drop(branches);
        encode_branch_rpc_resp(&resp)
    })
}

fn register_projection(
    router: &mut MultiplexRouter,
    state: Arc<RecordingGroupState>,
) -> Result<()> {
    register_routes(
        router,
        [PATH_PROJECTION_READ, PATH_PROJECTION_WRITE],
        move |body| {
            let req = decode_projection_rpc_req(body)?;
            let mut projections = state.projections.lock();
            let resp = match req {
                ProjectionRpcReq::Origin(_) | ProjectionRpcReq::CreateOverlay(..) => {
                    return Err(Error::Unauthorized);
                }
                ProjectionRpcReq::Inspect(id) => {
                    ProjectionRpcResp::Inspect(projections.get(&id).cloned().map(|projection| {
                        Box::new(MountedProjection {
                            projection,
                            incarnation: 1,
                        })
                    }))
                }
                ProjectionRpcReq::DeleteBound(r, 1) => {
                    projections
                        .remove(&r.projection_id)
                        .ok_or(Error::NotFound)?;
                    ProjectionRpcResp::Unit
                }
                ProjectionRpcReq::Delete(_) | ProjectionRpcReq::DeleteBound(..) => {
                    return Err(Error::conflict("stale incarnation"));
                }
                ProjectionRpcReq::Create(r) => {
                    let pref = ProjectionRef {
                        projection_id: r.spec.projection_id.clone(),
                        export_path: r.spec.export_path,
                        source: r.spec.source,
                        mode: r.spec.mode,
                        rbac: r.spec.rbac,
                        file_count: 0,
                        dir_count: 1,
                        total_bytes: 0,
                        copied_bytes: 0,
                        created_at_ms: 1,
                    };
                    projections.insert(r.spec.projection_id, pref.clone());
                    ProjectionRpcResp::Create(pref)
                }
                ProjectionRpcReq::Get(id) => ProjectionRpcResp::Get(projections.get(&id).cloned()),
                ProjectionRpcReq::List => {
                    ProjectionRpcResp::List(projections.values().cloned().collect())
                }
            };
            drop(projections);
            encode_projection_rpc_resp(&resp)
        },
    )
}

fn register_autorag(router: &mut MultiplexRouter, state: Arc<RecordingGroupState>) -> Result<()> {
    register_routes(
        router,
        [PATH_AUTORAG_READ, PATH_AUTORAG_EVENT, PATH_AUTORAG_ADMIN],
        move |body| {
            let req = decode_autorag_rpc_req(body)?;
            let mut policies = state.policies.lock();
            let read_status = |policies: &BTreeMap<String, AutoRagPolicy>, policy_id: &str| {
                policies.get(policy_id).cloned().map(|policy| {
                    Box::new(AutoRagStatusReply {
                        policy,
                        stats: Default::default(),
                        dlq_entries: Vec::new(),
                        dlq_next_cursor: None,
                    })
                })
            };
            let resp = match req {
                AutoRagRpcReq::UpsertPolicy(p) => {
                    policies.insert(p.policy_id.clone(), p);
                    AutoRagRpcResp::Unit
                }
                AutoRagRpcReq::GetStatus { policy_id } => {
                    state.point_status_reads.fetch_add(1, Ordering::Relaxed);
                    AutoRagRpcResp::Status(read_status(&policies, &policy_id))
                }
                AutoRagRpcReq::GetStatuses { policy_ids } => {
                    assert!((1..=MAX_AUTORAG_STATUS_BATCH).contains(&policy_ids.len()));
                    state.status_batches.lock().push(policy_ids.clone());
                    if policy_ids.iter().any(|id| id == "rag-read-error") {
                        return Err(Error::InvalidArgument("status read failed".into()));
                    }
                    match state.short_status_replies.lock().pop_front() {
                        Some(1) => AutoRagRpcResp::Status(read_status(&policies, &policy_ids[0])),
                        prefix => AutoRagRpcResp::Statuses(
                            policy_ids
                                .iter()
                                .take(prefix.unwrap_or(policy_ids.len()))
                                .map(|id| read_status(&policies, id))
                                .collect(),
                        ),
                    }
                }
                AutoRagRpcReq::ListPolicies => {
                    AutoRagRpcResp::Policies(policies.values().cloned().collect())
                }
                AutoRagRpcReq::EnqueueEvent {
                    dataset_hint_id, ..
                } => {
                    state.events.lock().push(dataset_hint_id);
                    AutoRagRpcResp::Unit
                }
                AutoRagRpcReq::QueueStats => AutoRagRpcResp::QueueStats(AutoRagQueueStats {
                    enqueued_total: state.events.lock().len() as u64,
                    ..Default::default()
                }),
                _ => AutoRagRpcResp::Unit,
            };
            drop(policies);
            encode_autorag_rpc_resp(&resp)
        },
    )
}

pub(super) struct GroupMockExtension {
    pub(super) tag: &'static str,
    pub(super) state: Arc<RecordingGroupState>,
}

impl RpcServiceExtension for GroupMockExtension {
    fn name(&self) -> &str {
        "multi-group-mock"
    }

    fn register(&self, router: &mut MultiplexRouter) -> Result<()> {
        register_sqs(router, self.tag, Arc::clone(&self.state))?;
        register_branch(router, Arc::clone(&self.state))?;
        register_projection(router, Arc::clone(&self.state))?;
        register_autorag(router, Arc::clone(&self.state))
    }
}
