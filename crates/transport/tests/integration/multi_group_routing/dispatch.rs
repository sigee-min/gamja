use super::recorders::RecordingGroupState;
use bytes::Bytes;
use contracts::{
    auto_rag::{
        AutoRagDlqPage, AutoRagPolicy, AutoRagStatusReply, DLQ_PAGE_SIZE,
        rpc::{
            AutoRagQueueStats, AutoRagRpcReq, AutoRagRpcResp, MAX_AUTORAG_STATUS_BATCH,
            PolicyMutation, decode_autorag_rpc_req, encode_autorag_rpc_resp,
        },
    },
    block::{BlockVolumeInfo, BlockVolumeStatus},
    branch::{BranchRef, BranchStatus},
    branch_rpc::{
        BranchRpcReq, BranchRpcResp, PATH_BRANCH_CALL, decode_branch_rpc_req,
        encode_branch_rpc_resp,
    },
    projection_rpc::{
        MountedProjection, PATH_PROJECTION_READ, PATH_PROJECTION_WRITE, ProjectionOrigin,
        ProjectionRpcReq, ProjectionRpcResp, decode_projection_rpc_req, encode_projection_rpc_resp,
    },
    replication::{AuthorityTerm, ReplicaGroupId},
    routing::{OwnerEpoch, ShardId},
    sqs::{
        CreateQueueResp, GetQueueAttributesResp, GetQueueUrlResp, ListQueuesResp, QueueAuthzInfo,
        SendMessageResp, SqsError, SqsOperation as O, SqsRpcRequest as Q, SqsRpcResponse as R,
        decode_rpc_request, encode_rpc_response,
    },
    table::decision::{BranchPlacement, DecisionAuthority},
    unified_view::ProjectionRef,
};
use model::{Error, Result};
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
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
        O::CreateQueue,
        O::GetQueueUrl,
        O::GetQueueAttributes,
        O::ListQueues,
        O::SendMessage,
        O::SendMessageBatch,
        O::ChangeMessageVisibility,
        O::GetQueueAuthzInfo,
    ]
    .map(O::rpc_path);
    register_routes(router, paths, move |body| {
        let req = decode_rpc_request(body)?;
        if !matches!(req, Q::ListQueues(_)) {
            state.sqs_frames.lock().push(body.to_vec());
        }
        let mut queues = state.sqs_queues.lock();
        let missing = || R::SqsErr(SqsError::non_existent_queue());
        let url_for = |ns: &str, name: &str| format!("https://sqs.local/{ns}/{name}");
        let resp = match req {
            Q::CreateQueue(r) => {
                let url = url_for(&r.namespace, &r.queue_name);
                let arn = format!("arn:aws:sqs:us-east-1:{}:{}", r.namespace, r.queue_name);
                queues.insert(url.clone(), arn.clone());
                R::CreateQueue(CreateQueueResp {
                    queue_url: url,
                    queue_arn: arn,
                })
            }
            Q::GetQueueUrl(r) => {
                let url = url_for(r.effective_namespace().unwrap(), &r.queue_name);
                if queues.contains_key(&url) {
                    R::GetQueueUrl(GetQueueUrlResp { queue_url: url })
                } else {
                    missing()
                }
            }
            Q::GetQueueAttributes(r) => {
                if queues.contains_key(&r.queue_url) {
                    R::GetQueueAttributes(GetQueueAttributesResp {
                        generation: 1,
                        revision: 1,
                        attributes: BTreeMap::from([("GroupTag".into(), tag.into())]),
                    })
                } else {
                    missing()
                }
            }
            Q::SendMessage(r) => {
                if queues.contains_key(&r.queue_url) {
                    R::SendMessage(SendMessageResp {
                        message_id: format!("msg-{tag}"),
                        md5_of_message_body: "0".repeat(32),
                        ..Default::default()
                    })
                } else {
                    missing()
                }
            }
            Q::SendMessageBatch(_) => R::SendMessageBatch(Default::default()),
            Q::ChangeMessageVisibility(r) if r.execution.is_some() => {
                R::ExecutionAdmitted(r.execution.unwrap().admit(None, 2, 1).unwrap())
            }
            Q::GetQueueAuthzInfo { queue_url } => R::GetQueueAuthzInfo(QueueAuthzInfo {
                queue_arn: queues.get(&queue_url).cloned().unwrap_or_default(),
                namespace: "root".into(),
                policy_json: None,
            }),
            Q::ListQueues(r) => state.sqs_list_script.lock().pop_front().map_or_else(
                || {
                    let ns = format!("https://sqs.local/{}/", r.namespace);
                    let lim = r.max_results.unwrap_or(1000) as usize;
                    let pfx = r.queue_name_prefix.as_deref().unwrap_or("");
                    let mut u: Vec<_> = queues
                        .keys()
                        .filter(|k| {
                            k.strip_prefix(&ns).is_some_and(|n| {
                                n.starts_with(pfx) && r.next_token.as_deref().is_none_or(|a| n > a)
                            })
                        })
                        .cloned()
                        .collect();
                    let nt = (r.max_results.is_some() && u.len() > lim && lim > 0)
                        .then(|| u[lim - 1][ns.len()..].to_owned());
                    u.truncate(lim);
                    R::ListQueues(ListQueuesResp {
                        queue_urls: u,
                        next_token: nt,
                    })
                },
                |s| s.map_or_else(R::SqsErr, R::ListQueues),
            ),
            _ => R::Ack,
        };
        drop(queues);
        encode_rpc_response(&resp)
    })
}

pub(super) static BRANCH_LIST_CALLS: [AtomicUsize; 2] = [AtomicUsize::new(0), AtomicUsize::new(0)];

fn register_branch(
    router: &mut MultiplexRouter,
    tag: &'static str,
    state: Arc<RecordingGroupState>,
) -> Result<()> {
    let idx = usize::from(tag != "group-a");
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
                BRANCH_LIST_CALLS[idx].fetch_add(1, Ordering::Relaxed);
                BranchRpcResp::Branches(branches.values().cloned().collect())
            }
            BranchRpcReq::ListBlockVolumes => {
                BRANCH_LIST_CALLS[idx].fetch_add(1, Ordering::Relaxed);
                BranchRpcResp::BlockVolumes(vec![BlockVolumeInfo {
                    volume_id: format!("vol-{tag}"),
                    shard: ShardId(idx as u32 + 1),
                    owner_epoch: OwnerEpoch(1),
                    capacity_bytes: 1024,
                    status: BlockVolumeStatus::Detached,
                    attachment_generation: 1,
                }])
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
                ProjectionRpcReq::Origin(id) => ProjectionRpcResp::Origin(
                    state.branches.lock().get(&id).cloned().map(|branch| {
                        Box::new(ProjectionOrigin {
                            branch,
                            incarnation: 1,
                            placement: BranchPlacement {
                                participant: DecisionAuthority {
                                    group: ReplicaGroupId([1; 16]),
                                    term: AuthorityTerm(1),
                                },
                                shard: 0,
                                epoch: 1,
                                revision: 1,
                            },
                        })
                    }),
                ),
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
                ProjectionRpcReq::Create(r) | ProjectionRpcReq::CreateOverlay(r, _) => {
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
                ProjectionRpcReq::Get(id) if id.as_str() == "err" => return Err(Error::NotFound),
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

pub(super) static REPLAY_LIMITS: [AtomicUsize; 2] = [AtomicUsize::new(0), AtomicUsize::new(0)];

fn register_autorag(
    router: &mut MultiplexRouter,
    tag: &'static str,
    state: Arc<RecordingGroupState>,
) -> Result<()> {
    let idx = usize::from(tag != "group-a");
    register_routes(
        router,
        [PATH_AUTORAG_READ, PATH_AUTORAG_EVENT, PATH_AUTORAG_ADMIN],
        move |body| {
            state.autorag_calls.fetch_add(1, Ordering::Relaxed);
            let req = decode_autorag_rpc_req(body)?;
            if let AutoRagRpcReq::ReplayDlq { limit, .. }
            | AutoRagRpcReq::Mutate {
                change: PolicyMutation::Replay { limit, .. },
                ..
            } = &req
            {
                REPLAY_LIMITS[idx].store(*limit, Ordering::Relaxed);
            }
            if let Some(res) = state.autorag_script.lock().pop_front() {
                return encode_autorag_rpc_resp(&res?);
            }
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
                AutoRagRpcReq::ListAllDlq { limit, after } => {
                    let mut entries = state.autorag_dlq.lock().clone();
                    entries.retain(|x| after.as_deref().is_none_or(|a| x.cursor().as_str() > a));
                    entries.sort_by_key(|x| x.cursor());
                    let lim = limit.unwrap_or(DLQ_PAGE_SIZE);
                    let next_cursor =
                        (entries.len() > lim && lim > 0).then(|| entries[lim - 1].cursor());
                    entries.truncate(lim);
                    AutoRagRpcResp::Dlq(AutoRagDlqPage {
                        entries,
                        next_cursor,
                    })
                }
                AutoRagRpcReq::DrainNow => AutoRagRpcResp::Drained(state.events.lock().len()),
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
        register_branch(router, self.tag, Arc::clone(&self.state))?;
        register_projection(router, Arc::clone(&self.state))?;
        register_autorag(router, self.tag, Arc::clone(&self.state))
    }
}
