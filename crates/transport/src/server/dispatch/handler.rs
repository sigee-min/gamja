use super::super::{
    ResponseBody, ServerState, agent, block, catalog, files, objects, rbac,
    registry::{ExtensionContext, ExtensionRoute},
    routes::{
        self, AgentRoute, BlockRoute, FilesRoute, ObjectRoute, ReplicationRoute, RouteId,
        TableRoute,
    },
    table, work,
};
use super::framing::{
    RpcRequest, dispatch_controller_json, extract_peer_identity, is_controller_json_path,
    reject_pre_body, reply_error, response, validate_rpc_envelope,
};
use crate::metrics::RpcRoute as MetricsRpcRoute;
use hyper::Response;
use model::Error;
use std::sync::Arc;

pub(crate) async fn handle_rpc(
    request: RpcRequest,
    state: Arc<ServerState>,
) -> Response<ResponseBody> {
    let route = MetricsRpcRoute::from_path(request.path());
    let guard = state.rpc_metrics.enter(route);
    let resp = dispatch_request(request, &state).await;
    guard.finish_status(resp.status().as_u16());
    resp
}

async fn dispatch_request(request: RpcRequest, state: &Arc<ServerState>) -> Response<ResponseBody> {
    if let Err(error) = validate_rpc_envelope(&request, state) {
        return reject_pre_body(request.into_body(), reply_error(error)).await;
    }
    if is_controller_json_path(request.path())
        && let Some(controller_api) = &state.services.control.controller_api
    {
        return dispatch_controller_json(request, state, controller_api.as_ref()).await;
    }
    if let Some(ct) = request.headers().get(hyper::header::CONTENT_TYPE)
        && ct.as_bytes() != b"application/x-gamja-rpc"
    {
        return reject_pre_body(
            request.into_body(),
            reply_error(Error::InvalidArgument("invalid RPC content type".into())),
        )
        .await;
    }

    let principal = request.peer().map(|p| p.principal());
    if let Some(route) = routes::lookup_by_path(request.path()) {
        let authorized = match rbac::authorize_resolved_route(
            route,
            request.headers(),
            state.config.enforces_role_rbac(),
            principal,
            state.config.allow_console_admin,
        ) {
            Ok(scope) => scope,
            Err(error) => return reject_pre_body(request.into_body(), reply_error(error)).await,
        };
        return dispatch_authorized_route(route.id, request, authorized, state).await;
    }

    if let Some(extension_route) = state.services.extensions.get(request.path()) {
        if let Err(error) = rbac::authorize_extension_route(
            extension_route.rbac(),
            state.config.enforces_role_rbac(),
            principal,
        ) {
            return reject_pre_body(request.into_body(), reply_error(error)).await;
        }
        return dispatch_extension_route(extension_route, request, state).await;
    }

    reject_pre_body(
        request.into_body(),
        reply_error(Error::InvalidArgument("unknown RPC service path".into())),
    )
    .await
}

async fn dispatch_extension_route(
    route: &ExtensionRoute,
    request: RpcRequest,
    state: &ServerState,
) -> Response<ResponseBody> {
    let RpcRequest {
        path,
        headers,
        peer,
        remote_addr: _,
        body,
    } = request;
    let (mut prepared, payload) =
        match work::prepare_message_bytes(body, state, route.io_class(), route.max_body_bytes())
            .await
        {
            Ok(prepared) => prepared,
            Err(error) => return reply_error(error),
        };
    let (peer, fingerprint) = extract_peer_identity(peer);
    if path.starts_with("/v1/sqs/")
        && payload.starts_with(model::binary::Magic::StackRegistryRpcWire.as_bytes())
    {
        let services = state.services.clone();
        return work::run_message(prepared, move || {
            services.publication(peer.map(|p| p.role), &path, &payload)
        })
        .await;
    }
    let trace = prepared.trace().cloned();
    prepared.observe_worker_start();
    let ctx = ExtensionContext {
        path,
        headers,
        peer,
        fingerprint,
        body: payload,
    };
    let outcome =
        tokio::time::timeout(state.config.request_timeout, route.handler().handle(ctx)).await;
    prepared.observe_worker_done();
    drop(prepared);

    let resp = match outcome {
        Ok(Ok(bytes)) => response(200, bytes),
        Ok(Err(error)) => reply_error(error),
        Err(_) => reply_error(Error::OutcomeUnknown(
            "RPC extension handler timed out".into(),
        )),
    };
    work::observed_reply(resp, trace.as_ref())
}

async fn dispatch_authorized_route(
    route_id: RouteId,
    request: RpcRequest,
    authorized: rbac::AuthorizedScope,
    state: &Arc<ServerState>,
) -> Response<ResponseBody> {
    match route_id {
        RouteId::ObjectsCall => {
            dispatch_objects(ObjectRoute::Call, request, authorized, state).await
        }
        RouteId::ObjectsRead => {
            dispatch_objects(ObjectRoute::Read, request, authorized, state).await
        }
        RouteId::ObjectsWrite => {
            dispatch_objects(ObjectRoute::Write, request, authorized, state).await
        }
        RouteId::ObjectsActivation => {
            dispatch_objects(ObjectRoute::Activation, request, authorized, state).await
        }
        RouteId::ObjectsClone => {
            dispatch_objects(ObjectRoute::Clone, request, authorized, state).await
        }
        RouteId::FilesCall => dispatch_files(FilesRoute::Call, request, authorized, state).await,
        RouteId::FilesRead => dispatch_files(FilesRoute::Read, request, authorized, state).await,
        RouteId::FilesWrite => dispatch_files(FilesRoute::Write, request, authorized, state).await,
        RouteId::Catalog => dispatch_catalog(request, authorized, state).await,
        RouteId::BlockCall => dispatch_block(BlockRoute::Call, request, authorized, state).await,
        RouteId::BlockRead => dispatch_block(BlockRoute::Read, request, authorized, state).await,
        RouteId::BlockAdmin => dispatch_block(BlockRoute::Admin, request, authorized, state).await,
        RouteId::Replication(repl_route) => dispatch_replication(repl_route, request, state).await,
        RouteId::AgentStatus | RouteId::AgentTelemetry => {
            dispatch_agent(AgentRoute::ReadOnly, request, state).await
        }
        RouteId::AgentAdmin => dispatch_agent(AgentRoute::Admin, request, state).await,
        RouteId::TableOp => dispatch_table(TableRoute::Op, request, authorized, state).await,
        RouteId::TableSplit => dispatch_table(TableRoute::Split, request, authorized, state).await,
        RouteId::TableAdmin => dispatch_table(TableRoute::Admin, request, authorized, state).await,
        RouteId::PlatformTableOp => {
            dispatch_table(TableRoute::PlatformOp, request, authorized, state).await
        }
        RouteId::PlatformTableEnsure => {
            dispatch_table(TableRoute::PlatformEnsure, request, authorized, state).await
        }
    }
}

async fn dispatch_catalog(
    request: RpcRequest,
    authorized: rbac::AuthorizedScope,
    state: &Arc<ServerState>,
) -> Response<ResponseBody> {
    if state.services.data.catalog.is_none() {
        return reject_pre_body(
            request.into_body(),
            reply_error(Error::InvalidArgument("unknown RPC service path".into())),
        )
        .await;
    }
    let rbac::AuthorizedScope::Catalog { role } = authorized else {
        return reject_pre_body(request.into_body(), reply_error(Error::Unauthorized)).await;
    };
    catalog::handle(request, role, state).await
}

async fn dispatch_block(
    route: BlockRoute,
    request: RpcRequest,
    authorized: rbac::AuthorizedScope,
    state: &ServerState,
) -> Response<ResponseBody> {
    if matches!(route, BlockRoute::Admin) {
        if state.block_admin().is_none() {
            return reject_pre_body(
                request.into_body(),
                reply_error(Error::InvalidArgument("unknown RPC service path".into())),
            )
            .await;
        }
        let rbac::AuthorizedScope::BlockAdmin { role } = authorized else {
            return reject_pre_body(request.into_body(), reply_error(Error::Unauthorized)).await;
        };
        return block::admin(request, role, state).await;
    }
    let Some(block_cfg) = &state.services.data.block else {
        return reject_pre_body(
            request.into_body(),
            reply_error(Error::InvalidArgument("unknown RPC service path".into())),
        )
        .await;
    };
    let owner = block_cfg.owner.clone();
    match route {
        BlockRoute::Call => block::call(request, owner, block_cfg.local_writer, state).await,
        BlockRoute::Read => block::read(request, owner, block_cfg.local_writer, state).await,
        BlockRoute::Admin => unreachable!(),
    }
}

async fn dispatch_replication(
    route: ReplicationRoute,
    request: RpcRequest,
    state: &Arc<ServerState>,
) -> Response<ResponseBody> {
    if state.services.replication.is_empty() {
        return reject_pre_body(
            request.into_body(),
            reply_error(Error::InvalidArgument("unknown RPC service path".into())),
        )
        .await;
    }
    let principal = request.peer().map(|p| p.principal());
    if state.services.control.controller_api.is_some()
        && state.config.enforces_role_rbac()
        && principal.is_none_or(|p| p.role != pki::PeerRole::Controller)
    {
        return reject_pre_body(request.into_body(), reply_error(Error::Unauthorized)).await;
    }
    crate::replication::server::handle(route, request, state).await
}

async fn dispatch_agent(
    route: AgentRoute,
    request: RpcRequest,
    state: &ServerState,
) -> Response<ResponseBody> {
    let Some(agent) = state.services.control.agent_admin.clone() else {
        return reject_pre_body(
            request.into_body(),
            reply_error(Error::InvalidArgument("unknown RPC service path".into())),
        )
        .await;
    };
    match route {
        AgentRoute::Admin => agent::admin(request, agent, state).await,
        AgentRoute::ReadOnly => agent::read_only(request, agent, state).await,
    }
}

async fn dispatch_table(
    route: TableRoute,
    request: RpcRequest,
    authorized: rbac::AuthorizedScope,
    state: &Arc<ServerState>,
) -> Response<ResponseBody> {
    if state.services.data.table.is_none() {
        return reject_pre_body(
            request.into_body(),
            reply_error(Error::InvalidArgument("unknown RPC service path".into())),
        )
        .await;
    }
    match route {
        TableRoute::Op => {
            let rbac::AuthorizedScope::Table { role } = authorized else {
                return reject_pre_body(request.into_body(), reply_error(Error::Unauthorized))
                    .await;
            };
            table::op(request, role, state).await
        }
        TableRoute::PlatformOp => {
            let rbac::AuthorizedScope::Table { role } = authorized else {
                return reject_pre_body(request.into_body(), reply_error(Error::Unauthorized))
                    .await;
            };
            table::platform_op(request, role, state).await
        }
        TableRoute::PlatformEnsure => {
            let rbac::AuthorizedScope::Table { role } = authorized else {
                return reject_pre_body(request.into_body(), reply_error(Error::Unauthorized))
                    .await;
            };
            table::platform_ensure(request, role, state).await
        }
        TableRoute::Admin => table::admin(request, state).await,
        TableRoute::Split => table::split(request, state).await,
    }
}

async fn dispatch_objects(
    route: ObjectRoute,
    request: RpcRequest,
    authorized: rbac::AuthorizedScope,
    state: &ServerState,
) -> Response<ResponseBody> {
    let Some(objects_cfg) = &state.services.data.objects else {
        return reject_pre_body(
            request.into_body(),
            reply_error(Error::InvalidArgument("unknown RPC service path".into())),
        )
        .await;
    };
    if let Some(expected_epoch) = objects_cfg.epoch
        && let Err(error) = objects::check_epoch(request.headers(), expected_epoch)
    {
        return reject_pre_body(request.into_body(), reply_error(error)).await;
    }
    let rbac::AuthorizedScope::Object { scope } = authorized else {
        return reject_pre_body(request.into_body(), reply_error(Error::Unauthorized)).await;
    };
    let owner = match objects::publication_owner(&request) {
        Ok(owner) => owner,
        Err(error) => return reject_pre_body(request.into_body(), reply_error(error)).await,
    };
    if matches!(route, ObjectRoute::Activation) {
        return objects::activation(request.body(), state.config.object_activation_digest);
    }
    let service = match objects_cfg.resolve(&scope) {
        Ok(service) => service,
        Err(error) => return reject_pre_body(request.into_body(), reply_error(error)).await,
    };
    match route {
        ObjectRoute::Call => objects::call(request, service, state, owner).await,
        ObjectRoute::Read => objects::read(request, service, state).await,
        ObjectRoute::Write => objects::write(request, service, state, owner).await,
        ObjectRoute::Clone => objects::clone_op(request, service, state, owner).await,
        ObjectRoute::Activation => unreachable!(),
    }
}

async fn dispatch_files(
    route: FilesRoute,
    request: RpcRequest,
    authorized: rbac::AuthorizedScope,
    state: &ServerState,
) -> Response<ResponseBody> {
    let Some(files_cfg) = &state.services.data.files else {
        return reject_pre_body(
            request.into_body(),
            reply_error(Error::InvalidArgument("unknown RPC service path".into())),
        )
        .await;
    };
    let rbac::AuthorizedScope::Files { dataset } = authorized else {
        return reject_pre_body(request.into_body(), reply_error(Error::Unauthorized)).await;
    };
    let (port, lease) = match files_cfg.resolve(dataset) {
        Ok(resolved) => resolved,
        Err(error) => return reject_pre_body(request.into_body(), reply_error(error)).await,
    };
    match route {
        FilesRoute::Call => files::call(request, port, lease, state).await,
        FilesRoute::Read => files::read(request, port, lease, state).await,
        FilesRoute::Write => files::write(request, port, lease, state).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        metrics::RpcMetrics,
        replication::wire as repl_wire,
        server::{MultiplexServices, ServerConfig, catalog, limits::InboundBody},
    };
    use bytes::Bytes;
    use contracts::{
        controller::{VoteReply, VoteRequest},
        replication::{
            AuthorityTerm, FetchLogReply, FetchLogRequest, QuorumReplica, ReadFenceReply,
            ReadFenceRequest, ReplicaGroupId, ReplicaId, ReplicateReply, ReplicatedBatch,
            ReplicatedEntry,
        },
    };
    use http_body_util::BodyExt;
    use hyper::HeaderMap;
    use model::{ChunkId, Result};
    use parking_lot::Mutex;
    use std::io::Read;
    use tokio::sync::Semaphore;

    struct RecordingQuorumReplica {
        id: ReplicaId,
        calls: Mutex<Vec<&'static str>>,
    }

    impl QuorumReplica for RecordingQuorumReplica {
        fn replica_id(&self) -> ReplicaId {
            self.id
        }

        fn replicate_batch(&self, _batch: &ReplicatedBatch) -> Result<ReplicateReply> {
            self.calls.lock().push("replicate");
            Ok(ReplicateReply::Accepted {
                term: AuthorityTerm(1),
                durable_order: 1,
            })
        }

        fn read_fence(&self, _request: ReadFenceRequest) -> Result<ReadFenceReply> {
            self.calls.lock().push("fence");
            Ok(ReadFenceReply::Confirmed {
                term: AuthorityTerm(1),
                durable_order: 1,
                durable_term: AuthorityTerm(1),
            })
        }

        fn request_vote(&self, _request: VoteRequest) -> Result<VoteReply> {
            self.calls.lock().push("vote");
            Ok(VoteReply {
                term: AuthorityTerm(1),
                granted: true,
            })
        }

        fn fetch_log(&self, _request: FetchLogRequest) -> Result<FetchLogReply> {
            self.calls.lock().push("fetch");
            Ok(FetchLogReply {
                term: AuthorityTerm(1),
                leader_commit: 1,
                earliest_retained_order: 1,
                batches: Vec::new(),
                has_more: false,
            })
        }
    }

    fn test_state(quorum: Arc<dyn QuorumReplica>) -> Arc<ServerState> {
        Arc::new(ServerState {
            config: ServerConfig::loopback(0, "0123456789abcdef0123456789abcdef"),
            authorization: None,
            workers: Arc::new(Semaphore::new(4)),
            services: MultiplexServices::builder().with_quorum(quorum).build(),
            catalog_leases: Arc::new(catalog::LeaseTable::default()),
            rpc_metrics: RpcMetrics::new(),
            keep_alive: false,
            block_checkpoint: None,
            attachment_recovery: None,
            block_ready: None,
        })
    }

    fn inline_req(mismatched_path: &str, body: Vec<u8>) -> RpcRequest {
        RpcRequest {
            path: mismatched_path.to_owned(),
            headers: HeaderMap::new(),
            peer: None,
            remote_addr: None,
            body: InboundBody::Inline(Some(Bytes::from(body))),
        }
    }

    #[tokio::test]
    async fn typed_route_dispatch_ignores_request_path_for_all_replication_routes() {
        let group = ReplicaGroupId([1; 16]);
        let replica_id = ReplicaId([2; 16]);
        let replica = Arc::new(RecordingQuorumReplica {
            id: replica_id,
            calls: Mutex::new(Vec::new()),
        });
        let state = test_state(replica.clone());

        let batch = ReplicatedBatch {
            group,
            term: AuthorityTerm(1),
            leader: replica_id,
            prev_order: 0,
            prev_term: AuthorityTerm::ZERO,
            entry_term: AuthorityTerm(1),
            leader_commit: 0,
            entries: vec![ReplicatedEntry {
                shard_id: 0,
                order: 1,
                epoch: 1,
                origin_incarnation: [3; 16],
                origin_sequence: 1,
                mutation: vec![1, 2, 3],
                payload: Bytes::new(),
                payload_hash: ChunkId::from_bytes(&[]),
            }],
        };
        let (mut reader, _) = repl_wire::BatchRequestReader::new(&batch).unwrap();
        let mut replicate_bytes = Vec::new();
        reader.read_to_end(&mut replicate_bytes).unwrap();
        let fence_bytes = repl_wire::encode_read_fence_request(ReadFenceRequest::probe(
            group,
            AuthorityTerm(1),
            replica_id,
        ))
        .unwrap()
        .finish()
        .unwrap();
        let fetch_bytes = repl_wire::encode_fetch_log_request(FetchLogRequest {
            group,
            requester: replica_id,
            min_term: AuthorityTerm(1),
            after_order: 0,
            max_entries: 1,
            max_bytes: 1024,
        })
        .unwrap()
        .finish()
        .unwrap();
        let vote_bytes = repl_wire::encode_vote_request(VoteRequest {
            group,
            term: AuthorityTerm(1),
            candidate: replica_id,
            last_order: 0,
            last_term: AuthorityTerm::ZERO,
        })
        .unwrap()
        .finish()
        .unwrap();

        // Dispatch via typed RouteId with deliberately mismatched request paths.
        for (route, wrong_path, body, expected_call) in [
            (
                ReplicationRoute::Replicate,
                "/v1/repl/quorum/vote",
                replicate_bytes,
                "replicate",
            ),
            (
                ReplicationRoute::Fence,
                "/v1/repl/quorum/fetch",
                fence_bytes.clone(),
                "fence",
            ),
            (
                ReplicationRoute::Fetch,
                "/v1/repl/quorum/replicate",
                fetch_bytes,
                "fetch",
            ),
            (
                ReplicationRoute::Vote,
                "/unrelated/path",
                vote_bytes,
                "vote",
            ),
        ] {
            let resp = dispatch_authorized_route(
                RouteId::Replication(route),
                inline_req(wrong_path, body),
                rbac::AuthorizedScope::None,
                &state,
            )
            .await;
            assert_eq!(resp.status().as_u16(), 200, "route {route:?} must succeed");
            assert_eq!(replica.calls.lock().last().copied(), Some(expected_call));
        }
        assert_eq!(
            *replica.calls.lock(),
            vec!["replicate", "fence", "fetch", "vote"]
        );

        // Even when request.path matches Fence, dispatching RouteId::Replication(Vote)
        // routes to Vote and rejects the Fence wire opcode.
        let mismatched = dispatch_authorized_route(
            RouteId::Replication(ReplicationRoute::Vote),
            inline_req("/v1/repl/quorum/fence", fence_bytes),
            rbac::AuthorizedScope::None,
            &state,
        )
        .await;
        assert_eq!(mismatched.status().as_u16(), 400);
        let body = mismatched.into_body().collect().await.unwrap().to_bytes();
        assert!(
            String::from_utf8_lossy(&body).contains("invalid RequestVote command"),
            "unexpected body: {}",
            String::from_utf8_lossy(&body)
        );
    }
}
