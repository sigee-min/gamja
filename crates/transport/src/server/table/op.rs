use super::{
    TableServices, admin::run_compact_vectors, elapsed_ns_since, require_ddl, require_directory,
    require_scan, require_stream, require_vector,
};
use crate::{
    metrics::RpcMetrics,
    server::{ResponseBody, ServerState, dispatch::RpcRequest, reply_error, work},
};
use contracts::table::{
    MAX_WIRE_FRAME_BYTES, TableId, TableRpcRequest, TableRpcResponse, TableSchema,
    TransactWriteAction, decode_rpc_request, encode_rpc_response, is_platform_table_name,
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
        dispatch_op(services, role, &bytes, &state_c.rpc_metrics)
    })
    .await
}

enum OpKind {
    Read,
    Write,
    Vector {
        nprobe: Option<usize>,
        oversample: Option<usize>,
    },
}

/// Collect `(table_id, is_write)` targets for every table-scoped request variant.
pub(super) fn collect_request_targets(req: &TableRpcRequest) -> Vec<(TableId, bool)> {
    match req {
        TableRpcRequest::GetItem(r) => vec![(r.table_id, false)],
        TableRpcRequest::Query(r) => vec![(r.table_id, false)],
        TableRpcRequest::Scan(r) => vec![(r.table_id, false)],
        TableRpcRequest::GetMetrics(id) => vec![(*id, false)],
        TableRpcRequest::GetTableSchema(id) => vec![(*id, false)],
        TableRpcRequest::Decision(_) | TableRpcRequest::GetTableSchemaByName(_) => Vec::new(),
        TableRpcRequest::GetDirectory(id) => vec![(*id, false)],
        TableRpcRequest::RouteKey { table_id, .. } => vec![(*table_id, false)],
        TableRpcRequest::PutItem(r) => vec![(r.table_id, true)],
        TableRpcRequest::UpdateItem(r) => vec![(r.table_id, true)],
        TableRpcRequest::DeleteItem(r) => vec![(r.table_id, true)],
        TableRpcRequest::BatchGet(r) => r.tables.iter().map(|t| (t.table_id, false)).collect(),
        TableRpcRequest::BatchWrite(r) => r.tables.iter().map(|t| (t.table_id, true)).collect(),
        TableRpcRequest::TransactWrite(r) | TableRpcRequest::TransactWriteBefore(r, _) => r
            .items
            .iter()
            .map(|a| {
                let is_write = !matches!(a.as_ref(), TransactWriteAction::ConditionCheck { .. });
                (a.table_id(), is_write)
            })
            .collect(),
        TableRpcRequest::PrepareTransact(r) => vec![(r.action.table_id(), true)],
        TableRpcRequest::CommitTransact(r) => vec![(r.table_id, true)],
        TableRpcRequest::AbortTransact(r) => vec![(r.table_id, true)],
        TableRpcRequest::VectorQuery(r) => vec![(r.table_id, false)],
        TableRpcRequest::HybridQuery(r) => vec![(r.table_id, false)],
        TableRpcRequest::MultiVectorQuery(r) => vec![(r.table_id, false)],
        TableRpcRequest::CompactVectors(r) => vec![(r.table_id, true)],
        TableRpcRequest::PollCdc(r) => vec![(r.table_id, false)],

        TableRpcRequest::ApplyGsiBatch(r) => vec![(r.table_id, true)],
        // Id-less: the target id does not exist until the DDL port's catalog assigns it.
        TableRpcRequest::CreateTable(_) => Vec::new(),
        TableRpcRequest::UpdateTableSchema { table_id, .. } => vec![(*table_id, true)],
        TableRpcRequest::ListTables => Vec::new(),
        TableRpcRequest::DeleteTable(id) => vec![(*id, true)],
        TableRpcRequest::Fenced { inner, .. } => collect_request_targets(inner),
    }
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
    for (table_id, _) in collect_request_targets(req) {
        if dir.is_platform_managed_table(table_id) == Some(true) {
            return Err(Error::Unauthorized);
        }
    }
    Ok(())
}

fn dispatch_op(
    services: &TableServices,
    role: Option<PeerRole>,
    bytes: &[u8],
    metrics: &RpcMetrics,
) -> Result<Vec<u8>> {
    let req = decode_rpc_request(bytes)?;
    reject_platform_managed_on_user_path(services, &req)?;
    exec_rpc_request(services, role, req, metrics, false, encode_rpc_response)
}

pub(super) fn exec_rpc_request(
    services: &TableServices,
    role: Option<PeerRole>,
    req: TableRpcRequest,
    metrics: &RpcMetrics,
    allow_platform: bool,
    encode_resp: fn(&TableRpcResponse) -> Result<Vec<u8>>,
) -> Result<Vec<u8>> {
    let table = &services.table;
    let start = Instant::now();
    let table_metrics = metrics.table();
    let schema_response = |schema: TableSchema| {
        if !allow_platform && schema.is_platform_managed() {
            Err(Error::Unauthorized)
        } else {
            Ok(TableRpcResponse::TableSchema(Box::new(schema)))
        }
    };

    let (kind, resp) = match req {
        TableRpcRequest::Decision(request) => {
            return encode_resp(&TableRpcResponse::Decision(super::decision::dispatch(
                services,
                role,
                allow_platform,
                &request,
            )?));
        }
        TableRpcRequest::GetItem(r) => (
            OpKind::Read,
            table.get_item(&r).map(TableRpcResponse::GetItem),
        ),
        TableRpcRequest::Query(r) => (OpKind::Read, table.query(&r).map(TableRpcResponse::Query)),
        TableRpcRequest::Scan(r) => (
            OpKind::Read,
            require_scan(services)
                .and_then(|s| s.scan(&r))
                .map(TableRpcResponse::Scan),
        ),
        TableRpcRequest::GetMetrics(id) => (
            OpKind::Read,
            table.table_metrics(id).map(TableRpcResponse::Metrics),
        ),
        TableRpcRequest::PutItem(r) => (
            OpKind::Write,
            table.put_item(&r).map(TableRpcResponse::PutItem),
        ),
        TableRpcRequest::UpdateItem(r) => (
            OpKind::Write,
            table.update_item(&r).map(TableRpcResponse::UpdateItem),
        ),
        TableRpcRequest::DeleteItem(r) => (
            OpKind::Write,
            table.delete_item(&r).map(TableRpcResponse::DeleteItem),
        ),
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
            if !allow_platform && (spec.is_platform_managed() || is_platform_table_name(&spec.name))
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
        TableRpcRequest::BatchGet(r) => (
            OpKind::Read,
            table.batch_get(&r).map(TableRpcResponse::BatchGet),
        ),
        TableRpcRequest::BatchWrite(r) => (
            OpKind::Write,
            table.batch_write(&r).map(TableRpcResponse::BatchWrite),
        ),
        TableRpcRequest::TransactWriteBefore(r, before) => (
            OpKind::Write,
            table
                .transact_write_before(&r, before)
                .map(|()| TableRpcResponse::Ack),
        ),
        TableRpcRequest::TransactWrite(r) => (
            OpKind::Write,
            table
                .transact_write(&r)
                .map(TableRpcResponse::TransactWrite),
        ),
        TableRpcRequest::PrepareTransact(r) => (
            OpKind::Write,
            table
                .prepare_transact_item(&r)
                .map(TableRpcResponse::PrepareTransact),
        ),
        TableRpcRequest::CommitTransact(r) => (
            OpKind::Write,
            table.commit_transact(&r).map(|()| TableRpcResponse::Ack),
        ),
        TableRpcRequest::AbortTransact(r) => (
            OpKind::Write,
            table.abort_transact(&r).map(|()| TableRpcResponse::Ack),
        ),
        TableRpcRequest::VectorQuery(r) => (
            OpKind::Vector {
                nprobe: r.nprobe,
                oversample: r.oversample,
            },
            require_vector(services)
                .and_then(|v| v.vector_query(&r))
                .map(TableRpcResponse::VectorQuery),
        ),
        TableRpcRequest::HybridQuery(r) => (
            OpKind::Vector {
                nprobe: r.nprobe,
                oversample: None,
            },
            require_vector(services)
                .and_then(|v| v.hybrid_query(&r))
                .map(TableRpcResponse::HybridQuery),
        ),
        TableRpcRequest::MultiVectorQuery(r) => (
            OpKind::Vector {
                nprobe: None,
                oversample: None,
            },
            require_vector(services)
                .and_then(|v| v.multi_vector_query(&r))
                .map(TableRpcResponse::MultiVectorQuery),
        ),
        TableRpcRequest::CompactVectors(r) => {
            if let Some(peer_role) = role
                && !matches!(
                    peer_role,
                    PeerRole::Controller | PeerRole::Agent | PeerRole::Console | PeerRole::CliAdmin
                )
            {
                return Err(Error::Unauthorized);
            }
            return model::io::with_class(Class::Background, || {
                run_compact_vectors(services, &r, start, table_metrics)
            });
        }
        TableRpcRequest::PollCdc(r) => (
            OpKind::Read,
            require_stream(services)
                .and_then(|s| s.poll_cdc(&r))
                .map(TableRpcResponse::PollCdc),
        ),

        TableRpcRequest::ApplyGsiBatch(r) => {
            if let Some(peer_role) = role
                && !matches!(peer_role, PeerRole::Agent | PeerRole::Controller)
            {
                return Err(Error::Unauthorized);
            }
            (
                OpKind::Write,
                require_stream(services)
                    .and_then(|s| s.apply_gsi_batch(&r))
                    .map(|()| TableRpcResponse::Ack),
            )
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
            return exec_rpc_request(&fenced, role, *inner, metrics, allow_platform, encode_resp);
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
