use super::super::{
    ResponseBody, ServerState, agent, block, catalog, files, objects, rbac,
    registry::{ExtensionContext, ExtensionRoute},
    routes::{
        self, AgentRoute, BlockRoute, DispatchTarget, FilesRoute, ObjectRoute, ReplicationRoute,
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

async fn reject(request: RpcRequest, error: Error) -> Response<ResponseBody> {
    reject_pre_body(request.into_body(), reply_error(error)).await
}

fn unknown_path() -> Error {
    Error::InvalidArgument("unknown RPC service path".into())
}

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
        return reject(request, error).await;
    }
    if is_controller_json_path(request.path())
        && let Some(controller_api) = &state.services.control.controller_api
    {
        return dispatch_controller_json(request, state, controller_api.as_ref()).await;
    }
    if let Some(ct) = request.headers().get(hyper::header::CONTENT_TYPE)
        && ct.as_bytes() != b"application/x-gamja-rpc"
    {
        return reject(
            request,
            Error::InvalidArgument("invalid RPC content type".into()),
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
            Err(error) => return reject(request, error).await,
        };
        return dispatch_authorized_route(route.target, request, authorized, state).await;
    }

    if let Some(extension_route) = state.services.extensions.get(request.path()) {
        if let Err(error) = rbac::authorize_extension_route(
            extension_route.rbac(),
            state.config.enforces_role_rbac(),
            principal,
        ) {
            return reject(request, error).await;
        }
        return dispatch_extension_route(extension_route, request, state).await;
    }

    reject(request, unknown_path()).await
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
    target: DispatchTarget,
    request: RpcRequest,
    authorized: rbac::AuthorizedScope,
    state: &Arc<ServerState>,
) -> Response<ResponseBody> {
    match target {
        DispatchTarget::Objects(route) => dispatch_objects(route, request, authorized, state).await,
        DispatchTarget::Files(route) => dispatch_files(route, request, authorized, state).await,
        DispatchTarget::Catalog => {
            if state.services.data.catalog.is_none() {
                return reject(request, unknown_path()).await;
            }
            let rbac::AuthorizedScope::Catalog { role } = authorized else {
                return reject(request, Error::Unauthorized).await;
            };
            catalog::handle(request, role, state).await
        }
        DispatchTarget::Block(route) => dispatch_block(route, request, authorized, state).await,
        DispatchTarget::Replication(route) => dispatch_replication(route, request, state).await,
        DispatchTarget::Agent(route) => {
            let Some(agent) = state.services.control.agent_admin.clone() else {
                return reject(request, unknown_path()).await;
            };
            match route {
                AgentRoute::Admin => agent::admin(request, agent, state).await,
                AgentRoute::ReadOnly => agent::read_only(request, agent, state).await,
            }
        }
        DispatchTarget::Table(route) => dispatch_table(route, request, authorized, state).await,
    }
}

async fn dispatch_block(
    route: BlockRoute,
    request: RpcRequest,
    authorized: rbac::AuthorizedScope,
    state: &ServerState,
) -> Response<ResponseBody> {
    if matches!(route, BlockRoute::Admin) {
        if state.block_admin().is_none() {
            return reject(request, unknown_path()).await;
        }
        let rbac::AuthorizedScope::BlockAdmin { role } = authorized else {
            return reject(request, Error::Unauthorized).await;
        };
        return block::admin(request, role, state).await;
    }
    let Some(block_cfg) = &state.services.data.block else {
        return reject(request, unknown_path()).await;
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
        return reject(request, unknown_path()).await;
    }
    let principal = request.peer().map(|p| p.principal());
    if state.services.control.controller_api.is_some()
        && state.config.enforces_role_rbac()
        && principal.is_none_or(|p| p.role != pki::PeerRole::Controller)
    {
        return reject(request, Error::Unauthorized).await;
    }
    crate::replication::server::handle(route, request, state).await
}

async fn dispatch_table(
    route: TableRoute,
    request: RpcRequest,
    authorized: rbac::AuthorizedScope,
    state: &Arc<ServerState>,
) -> Response<ResponseBody> {
    if state.services.data.table.is_none() {
        return reject(request, unknown_path()).await;
    }
    match route {
        TableRoute::Admin => table::admin(request, state).await,
        TableRoute::Split => table::split(request, state).await,
        TableRoute::Op | TableRoute::PlatformOp | TableRoute::PlatformEnsure => {
            let rbac::AuthorizedScope::Table { role } = authorized else {
                return reject(request, Error::Unauthorized).await;
            };
            match route {
                TableRoute::Op => table::op(request, role, state).await,
                TableRoute::PlatformOp => table::platform_op(request, role, state).await,
                TableRoute::PlatformEnsure => table::platform_ensure(request, role, state).await,
                TableRoute::Admin | TableRoute::Split => unreachable!(),
            }
        }
    }
}

async fn dispatch_objects(
    route: ObjectRoute,
    request: RpcRequest,
    authorized: rbac::AuthorizedScope,
    state: &ServerState,
) -> Response<ResponseBody> {
    let Some(objects_cfg) = &state.services.data.objects else {
        return reject(request, unknown_path()).await;
    };
    if let Some(expected_epoch) = objects_cfg.epoch
        && let Err(error) = objects::check_epoch(request.headers(), expected_epoch)
    {
        return reject(request, error).await;
    }
    let rbac::AuthorizedScope::Object { scope } = authorized else {
        return reject(request, Error::Unauthorized).await;
    };
    let owner = match objects::publication_owner(&request) {
        Ok(owner) => owner,
        Err(error) => return reject(request, error).await,
    };
    if matches!(route, ObjectRoute::Activation) {
        return objects::activation(request.body(), state.config.object_activation_digest);
    }
    let service = match objects_cfg.resolve(&scope) {
        Ok(service) => service,
        Err(error) => return reject(request, error).await,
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
        return reject(request, unknown_path()).await;
    };
    let rbac::AuthorizedScope::Files { dataset } = authorized else {
        return reject(request, Error::Unauthorized).await;
    };
    let (port, lease) = match files_cfg.resolve(dataset) {
        Ok(resolved) => resolved,
        Err(error) => return reject(request, error).await,
    };
    match route {
        FilesRoute::Call => files::call(request, port, lease, state).await,
        FilesRoute::Read => files::read(request, port, lease, state).await,
        FilesRoute::Write => files::write(request, port, lease, state).await,
    }
}
