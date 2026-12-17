use super::{
    TableServices, elapsed_ns_since, require_ddl, require_directory, require_platform_ensure,
    require_scan, require_stream, require_vector,
};
use crate::{
    metrics::{RpcMetrics, TableRpcMetrics},
    server::{ResponseBody, ServerState, dispatch::RpcRequest, reply_error, work},
    table_2pc::decision::DecisionStore,
};
use contracts::table::{
    CompactVectorsReq, MAX_WIRE_FRAME_BYTES, TableRpcRequest, TableRpcResponse, TableSchema,
    decision::{DecisionPort, DecisionReply, DecisionRequest},
    decode_rpc_request, encode_rpc_response, is_platform_table_name,
};
use hyper::Response;
use model::{Error, Result, io::Class};
use pki::PeerRole;
use std::{sync::Arc, time::Instant};

pub(in crate::server) async fn op(
    request: RpcRequest,
    role: Option<PeerRole>,
    state: &Arc<ServerState>,
) -> Response<ResponseBody> {
    let (prepared, bytes) = match work::prepare_message_bounded(
        request.into_body(),
        state,
        Class::S3,
        MAX_WIRE_FRAME_BYTES,
    )
    .await
    {
        Ok(prepared) => prepared,
        Err(error) => return reply_error(error),
    };
    let state_c = Arc::clone(state);
    work::run_message(prepared, move || {
        let Some(services) = &state_c.services.data.table else {
            return Err(Error::InvalidArgument("unknown RPC service path".into()));
        };
        if bytes.starts_with(model::binary::Magic::StackRegistryRpcWire.as_bytes()) {
            return state_c
                .services
                .publication(role, crate::wire::table::PATH_OP, &bytes);
        }
        let req = decode_rpc_request(&bytes)?;
        reject_platform_managed_on_user_path(services, &req)?;
        exec_rpc_request(
            services,
            role,
            req,
            &state_c.rpc_metrics,
            false,
            encode_rpc_response,
        )
    })
    .await
}

pub(in crate::server) async fn admin(
    request: RpcRequest,
    state: &Arc<ServerState>,
) -> Response<ResponseBody> {
    let (prepared, bytes) = match work::prepare_message_bounded(
        request.into_body(),
        state,
        Class::Background,
        MAX_WIRE_FRAME_BYTES,
    )
    .await
    {
        Ok(prepared) => prepared,
        Err(error) => return reply_error(error),
    };
    let state_c = Arc::clone(state);
    work::run_message(prepared, move || {
        let Some(services) = &state_c.services.data.table else {
            return Err(Error::InvalidArgument("unknown RPC service path".into()));
        };
        match decode_rpc_request(&bytes)? {
            TableRpcRequest::CompactVectors(r) => {
                run_compact_vectors(services, &r, Instant::now(), state_c.rpc_metrics.table())
            }
            _ => Err(Error::InvalidArgument(
                "unsupported command on /v1/table/admin".into(),
            )),
        }
    })
    .await
}

fn run_compact_vectors(
    services: &TableServices,
    req: &CompactVectorsReq,
    start: Instant,
    table_metrics: &TableRpcMetrics,
) -> Result<Vec<u8>> {
    let res = require_vector(services).and_then(|v| v.compact_vectors(req));
    let elapsed_ns = elapsed_ns_since(start);
    match &res {
        Ok(c) => {
            table_metrics.record_compaction(true, elapsed_ns, c.compacted_vectors, c.segment_bytes)
        }
        Err(_) => table_metrics.record_compaction(false, elapsed_ns, 0, 0),
    }
    encode_rpc_response(&TableRpcResponse::CompactVectors(res?))
}

fn dispatch_decision(
    services: &TableServices,
    role: Option<PeerRole>,
    allow_platform: bool,
    request: &DecisionRequest,
) -> Result<DecisionReply> {
    if allow_platform || !matches!(role, Some(PeerRole::GatewayTable | PeerRole::Agent)) {
        return Err(Error::Unauthorized);
    }
    if let DecisionRequest::Branch { authority, .. } = request {
        if role != Some(PeerRole::Agent) || authority.is_none() {
            return Err(Error::Unauthorized);
        }
        return services
            .gateway_decisions
            .as_ref()
            .ok_or_else(|| Error::outcome_unknown("branch decision router unavailable"))?
            .decision(request);
    }
    if role == Some(PeerRole::GatewayTable) && request.id().is_some_and(|id| id.authority.is_none())
    {
        return services
            .gateway_decisions
            .as_ref()
            .ok_or_else(|| Error::outcome_unknown("decision router unavailable"))?
            .decision(request);
    }
    DecisionStore {
        clock: &model::time::SystemClock,
        table: services.table.as_ref(),
        directory: require_directory(services)?,
        ensure: require_platform_ensure(services)?,
    }
    .decision(request)
}

enum OpKind {
    Read,
    Write,
    Vector {
        nprobe: Option<usize>,
        oversample: Option<usize>,
    },
}

fn reject_platform_managed_on_user_path(
    services: &TableServices,
    req: &TableRpcRequest,
) -> Result<()> {
    let req = req.unwrap_fenced();
    if let TableRpcRequest::GetTableSchemaByName(name) = req
        && is_platform_table_name(name.as_str())
    {
        return Err(Error::Unauthorized);
    }
    if let TableRpcRequest::CreateTable(spec) = req
        && (spec.is_platform_managed() || is_platform_table_name(&spec.name))
    {
        return Err(Error::Unauthorized);
    }
    let Some(dir) = services.directory.as_deref() else {
        return Ok(());
    };
    for (table_id, _) in req.targets() {
        if dir.is_platform_managed_table(table_id) == Some(true) {
            return Err(Error::Unauthorized);
        }
    }
    Ok(())
}

macro_rules! dispatch_unary_table_ops {
    ($( $port:ident, $method:ident, $mode:ident, $req_var:ident, $req_ty:ty, $resp_var:ident, $resp_ty:ty, $kind:ident; )*) => {
        fn try_dispatch_unary(
            services: &TableServices,
            role: Option<PeerRole>,
            req: &TableRpcRequest,
        ) -> Option<(OpKind, Result<TableRpcResponse>)> {
            match req {
                $(
                    TableRpcRequest::$req_var(r) => {
                        let kind = dispatch_unary_table_ops!(@kind $kind, r);
                        if let Err(err) = dispatch_unary_table_ops!(@auth $kind, role) {
                            return Some((kind, Err(err)));
                        }
                        let res = dispatch_unary_table_ops!(@call $port, $method, $mode, services, r);
                        Some((kind, res.map(|v| dispatch_unary_table_ops!(@wrap $resp_var, v))))
                    }
                )*
                _ => None,
            }
        }
    };
    (@kind read, $r:ident) => { OpKind::Read };
    (@kind write, $r:ident) => { OpKind::Write };
    (@kind write_gsi, $r:ident) => { OpKind::Write };
    (@kind vector_full, $r:ident) => { OpKind::Vector { nprobe: $r.nprobe, oversample: $r.oversample } };
    (@kind vector_nprobe, $r:ident) => { OpKind::Vector { nprobe: $r.nprobe, oversample: None } };
    (@kind vector_none, $r:ident) => { OpKind::Vector { nprobe: None, oversample: None } };
    (@auth write_gsi, $role:ident) => {
        if let Some(peer_role) = $role
            && !matches!(peer_role, PeerRole::Agent | PeerRole::Controller)
        {
            Err(Error::Unauthorized)
        } else {
            Ok(())
        }
    };
    (@auth $other:ident, $role:ident) => { Ok::<(), Error>(()) };
    (@call table, $m:ident, val, $s:ident, $r:ident) => { $s.table.$m(*$r) };
    (@call table, $m:ident, $mode:ident, $s:ident, $r:ident) => { $s.table.$m($r) };
    (@call scan, $m:ident, $mode:ident, $s:ident, $r:ident) => { require_scan($s).and_then(|p| p.$m($r)) };
    (@call vector, $m:ident, $mode:ident, $s:ident, $r:ident) => { require_vector($s).and_then(|p| p.$m($r)) };
    (@call stream, $m:ident, $mode:ident, $s:ident, $r:ident) => { require_stream($s).and_then(|p| p.$m($r)) };
    (@wrap Ack, $v:ident) => {{ let () = $v; TableRpcResponse::Ack }};
    (@wrap $resp_var:ident, $v:ident) => { TableRpcResponse::$resp_var($v) };
}
contracts::for_each_table_op!(dispatch_unary_table_ops);

pub(super) fn exec_rpc_request(
    services: &TableServices,
    role: Option<PeerRole>,
    req: TableRpcRequest,
    metrics: &RpcMetrics,
    allow_platform: bool,
    encode_resp: fn(&TableRpcResponse) -> Result<Vec<u8>>,
) -> Result<Vec<u8>> {
    let start = Instant::now();
    let table_metrics = metrics.table();
    let schema_response = |schema: TableSchema| {
        if !allow_platform && schema.is_platform_managed() {
            Err(Error::Unauthorized)
        } else {
            Ok(TableRpcResponse::TableSchema(Box::new(schema)))
        }
    };

    let (kind, resp) = if let Some((kind, resp)) = try_dispatch_unary(services, role, &req) {
        if matches!(resp, Err(Error::Unauthorized)) {
            return Err(Error::Unauthorized);
        }
        (kind, resp)
    } else {
        match req {
            TableRpcRequest::Decision(request) => {
                return encode_resp(&TableRpcResponse::Decision(dispatch_decision(
                    services,
                    role,
                    allow_platform,
                    &request,
                )?));
            }
            TableRpcRequest::GetTableSchema(id) => (
                OpKind::Read,
                require_directory(services)
                    .and_then(|d| d.get_table_schema(id))
                    .and_then(schema_response),
            ),
            TableRpcRequest::GetTableSchemaByName(name) => (
                OpKind::Read,
                require_directory(services)
                    .and_then(|d| d.get_table_schema_by_name(&name))
                    .and_then(schema_response),
            ),
            TableRpcRequest::GetDirectory(id) => (
                OpKind::Read,
                require_directory(services)
                    .and_then(|d| d.get_directory(id))
                    .map(TableRpcResponse::DirectorySnapshot),
            ),
            TableRpcRequest::RouteKey { table_id, pk_bytes } => (
                OpKind::Read,
                require_directory(services)
                    .and_then(|d| d.route_key(table_id, &pk_bytes))
                    .map(TableRpcResponse::PartitionRange),
            ),
            TableRpcRequest::CreateTable(spec) => (
                OpKind::Write,
                if !allow_platform
                    && (spec.is_platform_managed() || is_platform_table_name(&spec.name))
                {
                    Err(Error::Unauthorized)
                } else {
                    require_ddl(services)
                        .and_then(|ddl| {
                            model::io::with_class(Class::Control, || ddl.create_table(&spec))
                        })
                        .map(|schema| TableRpcResponse::TableSchema(Box::new(schema)))
                },
            ),
            TableRpcRequest::UpdateTableSchema {
                table_id,
                expected_schema_version,
                update,
            } => (
                OpKind::Write,
                require_ddl(services)
                    .and_then(|ddl| {
                        model::io::with_class(Class::Control, || {
                            ddl.update_table_schema(table_id, expected_schema_version, &update)
                        })
                    })
                    .map(|schema| TableRpcResponse::TableSchema(Box::new(schema))),
            ),
            TableRpcRequest::ListTables => (
                OpKind::Read,
                require_ddl(services)
                    .and_then(|ddl| ddl.list_tables())
                    .map(|mut tables| {
                        if !allow_platform {
                            tables.retain(|s| !s.is_platform_managed());
                        }
                        TableRpcResponse::TableList(tables)
                    }),
            ),
            TableRpcRequest::DeleteTable(table_id) => (
                OpKind::Write,
                if !allow_platform
                    && services
                        .directory
                        .as_deref()
                        .and_then(|d| d.is_platform_managed_table(table_id))
                        == Some(true)
                {
                    Err(Error::Unauthorized)
                } else {
                    require_ddl(services)
                        .and_then(|ddl| {
                            model::io::with_class(Class::Control, || ddl.delete_table(table_id))
                        })
                        .map(|()| TableRpcResponse::Ack)
                },
            ),
            TableRpcRequest::TransactWriteBefore(r, before) => (
                OpKind::Write,
                services
                    .table
                    .transact_write_before(&r, before)
                    .map(|()| TableRpcResponse::Ack),
            ),
            TableRpcRequest::CompactVectors(r) => {
                if let Some(peer_role) = role
                    && !matches!(
                        peer_role,
                        PeerRole::Controller
                            | PeerRole::Agent
                            | PeerRole::Console
                            | PeerRole::CliAdmin
                    )
                {
                    return Err(Error::Unauthorized);
                }
                return model::io::with_class(Class::Background, || {
                    run_compact_vectors(services, &r, start, table_metrics)
                });
            }
            TableRpcRequest::Fenced { fences, inner } => {
                if matches!(&*inner, TableRpcRequest::Fenced { .. }) {
                    return Err(Error::InvalidArgument(
                        "nested schema incarnation fences are not allowed".into(),
                    ));
                }
                let mut fenced = services.clone();
                let mut enforced_by_port = false;
                if let Some(table) = services.table.with_schema_fences(&fences) {
                    fenced.table = table;
                    enforced_by_port = true;
                }
                if let Some(scan) = &services.scan
                    && let Some(fenced_scan) = scan.with_schema_fences(&fences)
                {
                    fenced.scan = Some(fenced_scan);
                    enforced_by_port = true;
                }
                if let Some(vector) = &services.vector
                    && let Some(fenced_vector) = vector.with_schema_fences(&fences)
                {
                    fenced.vector = Some(fenced_vector);
                    enforced_by_port = true;
                }
                if !enforced_by_port && !fences.is_empty() {
                    let Some(dir) = services.directory.as_deref() else {
                        return Err(Error::Conflict(
                        "table RPC service does not support required schema incarnation fencing"
                            .into(),
                    ));
                    };
                    for (tid, expected) in &fences {
                        let schema = dir.get_table_schema(*tid)?;
                        let actual = schema.incarnation_fingerprint();
                        if actual != *expected {
                            return Err(Error::Conflict(
                            format!(
                                "table '{}' ({}) schema mismatch: expected incarnation {expected:#018x}, got {actual:#018x}",
                                schema.name, tid.0
                            )
                            .into(),
                        ));
                        }
                    }
                }
                return exec_rpc_request(
                    &fenced,
                    role,
                    *inner,
                    metrics,
                    allow_platform,
                    encode_resp,
                );
            }
            _ => {
                unreachable!("every unary TableRpcRequest variant is handled by try_dispatch_unary")
            }
        }
    };
    let elapsed_ns = elapsed_ns_since(start);
    match kind {
        OpKind::Read => table_metrics.record_read(resp.is_ok(), elapsed_ns),
        OpKind::Write => table_metrics.record_write(resp.is_ok(), elapsed_ns),
        OpKind::Vector { nprobe, oversample } => {
            table_metrics.record_vector_query(resp.is_ok(), elapsed_ns, nprobe, oversample)
        }
    }
    encode_resp(&resp?)
}
