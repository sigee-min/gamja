use super::{
    TableServices, admin::run_compact_vectors, elapsed_ns_since, require_ddl, require_directory,
    require_scan, require_stream, require_vector,
};
use crate::{
    metrics::{RpcMetrics, TableRpcMetrics},
    server::{ResponseBody, ServerState, dispatch::RpcRequest, reply_error, work},
};
use contracts::table::{
    AbortTransactReq, ApplyGsiBatchReq, BatchGetReq, BatchWriteReq, CommitTransactReq,
    CompactVectorsReq, DeleteItemReq, GetItemReq, HybridQueryReq, MAX_WIRE_FRAME_BYTES,
    MultiVectorQueryReq, PollCdcReq, PrepareTransactReq, PutItemReq, QueryReq, ScanReq, TableId,
    TableName, TableRpcRequest, TableRpcResponse, TableSpec, TableWireVersion, TransactWriteAction,
    UpdateItemReq, VectorQueryReq, decode_rpc_request, encode_rpc_response_versioned,
    is_platform_table_name,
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
    let wire_version = super::negotiate_table_wire_version(request.headers());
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
    let wire_version = match wire_version {
        Ok(version) => version,
        Err(error) => return reply_error(error),
    };
    let state_c = Arc::clone(state);
    work::run_message(prepared, move || {
        let Some(services) = &state_c.services.data.table else {
            return Err(Error::InvalidArgument("unknown RPC service path".into()));
        };
        dispatch_op(services, role, &bytes, &state_c.rpc_metrics, wire_version)
    })
    .await
}

enum OpKind {
    Read,
    Write,
}

enum CrudOp {
    GetItem(GetItemReq),
    Query(QueryReq),
    Scan(ScanReq),
    GetMetrics(TableId),
    PutItem(PutItemReq),
    UpdateItem(UpdateItemReq),
    DeleteItem(DeleteItemReq),
    GetTableSchema(TableId),
    GetTableSchemaByName(TableName),
    GetDirectory(TableId),
    RouteKey {
        table_id: TableId,
        pk_bytes: Vec<u8>,
    },
    CreateTable(Box<TableSpec>),
    UpdateTableSchema {
        table_id: TableId,
        expected_schema_version: u64,
        update: contracts::table::TableSchemaUpdate,
    },
    ListTables,
    DeleteTable(TableId),
}

enum BatchTxOp {
    BatchGet(BatchGetReq),
    BatchWrite(BatchWriteReq),
    PrepareTransact(Box<PrepareTransactReq>),
    CommitTransact(CommitTransactReq),
    AbortTransact(AbortTransactReq),
}

enum VectorCdcOp {
    VectorQuery(VectorQueryReq),
    HybridQuery(HybridQueryReq),
    MultiVectorQuery(MultiVectorQueryReq),
    CompactVectors(CompactVectorsReq),
    PollCdc(PollCdcReq),

    ApplyGsiBatch(ApplyGsiBatchReq),
}

struct OpContext<'a> {
    services: &'a TableServices,
    role: Option<PeerRole>,
    start: Instant,
    table_metrics: &'a TableRpcMetrics,
    allow_platform: bool,
    encode_resp: fn(&TableRpcResponse) -> Result<Vec<u8>>,
}

impl OpContext<'_> {
    fn record_standard(&self, kind: OpKind, resp: Result<TableRpcResponse>) -> Result<Vec<u8>> {
        let elapsed_ns = elapsed_ns_since(self.start);
        match kind {
            OpKind::Read => self.table_metrics.record_read(resp.is_ok(), elapsed_ns),
            OpKind::Write => self.table_metrics.record_write(resp.is_ok(), elapsed_ns),
        }
        (self.encode_resp)(&resp?)
    }

    fn crud(&self, op: CrudOp) -> Result<Vec<u8>> {
        let services = self.services;
        let (kind, resp) = match op {
            CrudOp::GetItem(r) => (
                OpKind::Read,
                services.table.get_item(&r).map(TableRpcResponse::GetItem),
            ),
            CrudOp::Query(r) => (
                OpKind::Read,
                services.table.query(&r).map(TableRpcResponse::Query),
            ),
            CrudOp::Scan(r) => (
                OpKind::Read,
                require_scan(services)
                    .and_then(|s| s.scan(&r))
                    .map(TableRpcResponse::Scan),
            ),
            CrudOp::GetMetrics(id) => (
                OpKind::Read,
                services
                    .table
                    .table_metrics(id)
                    .map(TableRpcResponse::Metrics),
            ),
            CrudOp::PutItem(r) => (
                OpKind::Write,
                services.table.put_item(&r).map(TableRpcResponse::PutItem),
            ),
            CrudOp::UpdateItem(r) => (
                OpKind::Write,
                services
                    .table
                    .update_item(&r)
                    .map(TableRpcResponse::UpdateItem),
            ),
            CrudOp::DeleteItem(r) => (
                OpKind::Write,
                services
                    .table
                    .delete_item(&r)
                    .map(TableRpcResponse::DeleteItem),
            ),
            CrudOp::GetTableSchema(id) => (
                OpKind::Read,
                require_directory(services)
                    .and_then(|d| d.get_table_schema(id))
                    .and_then(|s| {
                        if !self.allow_platform && s.is_platform_managed() {
                            Err(Error::Unauthorized)
                        } else {
                            Ok(TableRpcResponse::TableSchema(Box::new(s)))
                        }
                    }),
            ),
            CrudOp::GetTableSchemaByName(name) => (
                OpKind::Read,
                require_directory(services)
                    .and_then(|d| d.get_table_schema_by_name(&name))
                    .and_then(|s| {
                        if !self.allow_platform && s.is_platform_managed() {
                            Err(Error::Unauthorized)
                        } else {
                            Ok(TableRpcResponse::TableSchema(Box::new(s)))
                        }
                    }),
            ),
            CrudOp::GetDirectory(id) => (
                OpKind::Read,
                require_directory(services)
                    .and_then(|d| d.get_directory(id))
                    .map(TableRpcResponse::DirectorySnapshot),
            ),
            CrudOp::RouteKey { table_id, pk_bytes } => (
                OpKind::Read,
                require_directory(services)
                    .and_then(|d| d.route_key(table_id, &pk_bytes))
                    .map(TableRpcResponse::PartitionRange),
            ),
            CrudOp::CreateTable(spec) => (
                OpKind::Write,
                if !self.allow_platform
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
            CrudOp::UpdateTableSchema {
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
            CrudOp::ListTables => (
                OpKind::Read,
                require_ddl(services)
                    .and_then(|ddl| ddl.list_tables())
                    .map(|mut tables| {
                        if !self.allow_platform {
                            tables.retain(|s| !s.is_platform_managed());
                        }
                        TableRpcResponse::TableList(tables)
                    }),
            ),
            CrudOp::DeleteTable(table_id) => (
                OpKind::Write,
                if !self.allow_platform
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
        };
        self.record_standard(kind, resp)
    }

    fn batch_tx(&self, op: BatchTxOp) -> Result<Vec<u8>> {
        let services = self.services;
        let (kind, resp) = match op {
            BatchTxOp::BatchGet(r) => (
                OpKind::Read,
                services.table.batch_get(&r).map(TableRpcResponse::BatchGet),
            ),
            BatchTxOp::BatchWrite(r) => (
                OpKind::Write,
                services
                    .table
                    .batch_write(&r)
                    .map(TableRpcResponse::BatchWrite),
            ),
            BatchTxOp::PrepareTransact(r) => (
                OpKind::Write,
                services
                    .table
                    .prepare_transact_item(&r)
                    .map(TableRpcResponse::PrepareTransact),
            ),
            BatchTxOp::CommitTransact(r) => (
                OpKind::Write,
                services
                    .table
                    .commit_transact(&r)
                    .map(|()| TableRpcResponse::Ack),
            ),
            BatchTxOp::AbortTransact(r) => (
                OpKind::Write,
                services
                    .table
                    .abort_transact(&r)
                    .map(|()| TableRpcResponse::Ack),
            ),
        };
        self.record_standard(kind, resp)
    }

    fn vector_cdc(&self, op: VectorCdcOp) -> Result<Vec<u8>> {
        let services = self.services;
        match op {
            VectorCdcOp::VectorQuery(r) => {
                let res = require_vector(services)
                    .and_then(|v| v.vector_query(&r))
                    .map(TableRpcResponse::VectorQuery);
                self.table_metrics.record_vector_query(
                    res.is_ok(),
                    elapsed_ns_since(self.start),
                    r.nprobe,
                    r.oversample,
                );
                (self.encode_resp)(&res?)
            }
            VectorCdcOp::HybridQuery(r) => {
                let res = require_vector(services)
                    .and_then(|v| v.hybrid_query(&r))
                    .map(TableRpcResponse::HybridQuery);
                self.table_metrics.record_vector_query(
                    res.is_ok(),
                    elapsed_ns_since(self.start),
                    r.nprobe,
                    None,
                );
                (self.encode_resp)(&res?)
            }
            VectorCdcOp::MultiVectorQuery(r) => {
                let res = require_vector(services)
                    .and_then(|v| v.multi_vector_query(&r))
                    .map(TableRpcResponse::MultiVectorQuery);
                self.table_metrics.record_vector_query(
                    res.is_ok(),
                    elapsed_ns_since(self.start),
                    None,
                    None,
                );
                (self.encode_resp)(&res?)
            }
            VectorCdcOp::CompactVectors(r) => {
                if let Some(peer_role) = self.role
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
                model::io::with_class(Class::Background, || {
                    run_compact_vectors(services, &r, self.start, self.table_metrics)
                })
            }
            VectorCdcOp::PollCdc(r) => self.record_standard(
                OpKind::Read,
                require_stream(services)
                    .and_then(|s| s.poll_cdc(&r))
                    .map(TableRpcResponse::PollCdc),
            ),

            VectorCdcOp::ApplyGsiBatch(r) => {
                if let Some(peer_role) = self.role
                    && !matches!(peer_role, PeerRole::Agent | PeerRole::Controller)
                {
                    return Err(Error::Unauthorized);
                }
                self.record_standard(
                    OpKind::Write,
                    require_stream(services)
                        .and_then(|s| s.apply_gsi_batch(&r))
                        .map(|()| TableRpcResponse::Ack),
                )
            }
        }
    }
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

fn encode_rpc_response_v1(resp: &TableRpcResponse) -> Result<Vec<u8>> {
    encode_rpc_response_versioned(resp, TableWireVersion::V1)
}

fn encode_rpc_response_v3(resp: &TableRpcResponse) -> Result<Vec<u8>> {
    encode_rpc_response_versioned(resp, TableWireVersion::V3)
}

fn encode_rpc_response_v4(resp: &TableRpcResponse) -> Result<Vec<u8>> {
    encode_rpc_response_versioned(resp, TableWireVersion::V4)
}

fn encode_rpc_response_v2(resp: &TableRpcResponse) -> Result<Vec<u8>> {
    encode_rpc_response_versioned(resp, TableWireVersion::V2)
}

fn dispatch_op(
    services: &TableServices,
    role: Option<PeerRole>,
    bytes: &[u8],
    metrics: &RpcMetrics,
    wire_version: TableWireVersion,
) -> Result<Vec<u8>> {
    let req = decode_rpc_request(bytes)?;
    if !wire_version.supports_stream_schema()
        && (matches!(
            req.unwrap_fenced(),
            TableRpcRequest::UpdateTableSchema { .. }
        ) || matches!(req.unwrap_fenced(), TableRpcRequest::CreateTable(spec) if spec.stream_specification.is_some()))
    {
        return Err(Error::Conflict(
            "stream metadata requires table wire version 3".into(),
        ));
    }
    reject_platform_managed_on_user_path(services, &req)?;
    let encode_resp = match wire_version {
        TableWireVersion::V1 => encode_rpc_response_v1,
        TableWireVersion::V2 => encode_rpc_response_v2,
        TableWireVersion::V3 => encode_rpc_response_v3,
        TableWireVersion::V4 => encode_rpc_response_v4,
    };
    exec_rpc_request(services, role, req, metrics, false, encode_resp)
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
    let ctx = OpContext {
        services,
        role,
        start: Instant::now(),
        table_metrics: metrics.table(),
        allow_platform,
        encode_resp,
    };

    match req {
        TableRpcRequest::Decision(request) => {
            use contracts::table::decision::DecisionPort;
            if allow_platform || !matches!(role, Some(PeerRole::GatewayTable | PeerRole::Agent)) {
                return Err(Error::Unauthorized);
            }
            // The gateway bootstrap group need not own the decision bucket.
            // Only gateway requests may forward. Agent RPCs terminate locally.
            if role == Some(PeerRole::GatewayTable)
                && request.id().is_some_and(|id| id.authority.is_none())
            {
                let router = services
                    .gateway_decisions
                    .as_ref()
                    .ok_or_else(|| Error::outcome_unknown("decision router unavailable"))?;
                return encode_resp(&TableRpcResponse::Decision(router.decision(&request)?));
            }
            let store = crate::table_2pc::decision::DecisionStore {
                clock: &model::time::SystemClock,
                table: services.table.as_ref(),
                directory: require_directory(services)?,
                ensure: super::require_platform_ensure(services)?,
            };
            encode_resp(&TableRpcResponse::Decision(store.decision(&request)?))
        }
        TableRpcRequest::GetItem(r) => ctx.crud(CrudOp::GetItem(r)),
        TableRpcRequest::Query(r) => ctx.crud(CrudOp::Query(r)),
        TableRpcRequest::Scan(r) => ctx.crud(CrudOp::Scan(r)),
        TableRpcRequest::GetMetrics(id) => ctx.crud(CrudOp::GetMetrics(id)),
        TableRpcRequest::PutItem(r) => ctx.crud(CrudOp::PutItem(r)),
        TableRpcRequest::UpdateItem(r) => ctx.crud(CrudOp::UpdateItem(r)),
        TableRpcRequest::DeleteItem(r) => ctx.crud(CrudOp::DeleteItem(r)),
        TableRpcRequest::GetTableSchema(id) => ctx.crud(CrudOp::GetTableSchema(id)),
        TableRpcRequest::GetTableSchemaByName(name) => ctx.crud(CrudOp::GetTableSchemaByName(name)),
        TableRpcRequest::GetDirectory(id) => ctx.crud(CrudOp::GetDirectory(id)),
        TableRpcRequest::RouteKey { table_id, pk_bytes } => {
            ctx.crud(CrudOp::RouteKey { table_id, pk_bytes })
        }
        TableRpcRequest::BatchGet(r) => ctx.batch_tx(BatchTxOp::BatchGet(r)),
        TableRpcRequest::BatchWrite(r) => ctx.batch_tx(BatchTxOp::BatchWrite(r)),
        TableRpcRequest::TransactWriteBefore(r, before) => {
            let result = table.transact_write_before(&r, before);
            ctx.record_standard(OpKind::Write, result.map(|()| TableRpcResponse::Ack))
        }
        TableRpcRequest::TransactWrite(r) => {
            let result = table.transact_write(&r);
            ctx.record_standard(OpKind::Write, result.map(TableRpcResponse::TransactWrite))
        }
        TableRpcRequest::PrepareTransact(r) => {
            ctx.batch_tx(BatchTxOp::PrepareTransact(Box::new(r)))
        }
        TableRpcRequest::CommitTransact(r) => ctx.batch_tx(BatchTxOp::CommitTransact(r)),
        TableRpcRequest::AbortTransact(r) => ctx.batch_tx(BatchTxOp::AbortTransact(r)),
        TableRpcRequest::VectorQuery(r) => ctx.vector_cdc(VectorCdcOp::VectorQuery(r)),
        TableRpcRequest::HybridQuery(r) => ctx.vector_cdc(VectorCdcOp::HybridQuery(r)),
        TableRpcRequest::MultiVectorQuery(r) => ctx.vector_cdc(VectorCdcOp::MultiVectorQuery(r)),
        TableRpcRequest::CompactVectors(r) => ctx.vector_cdc(VectorCdcOp::CompactVectors(r)),
        TableRpcRequest::PollCdc(r) => ctx.vector_cdc(VectorCdcOp::PollCdc(r)),

        TableRpcRequest::ApplyGsiBatch(r) => ctx.vector_cdc(VectorCdcOp::ApplyGsiBatch(r)),
        TableRpcRequest::CreateTable(s) => ctx.crud(CrudOp::CreateTable(s)),
        TableRpcRequest::UpdateTableSchema {
            table_id,
            expected_schema_version,
            update,
        } => ctx.crud(CrudOp::UpdateTableSchema {
            table_id,
            expected_schema_version,
            update,
        }),
        TableRpcRequest::ListTables => ctx.crud(CrudOp::ListTables),
        TableRpcRequest::DeleteTable(id) => ctx.crud(CrudOp::DeleteTable(id)),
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
            exec_rpc_request(&fenced, role, *inner, metrics, allow_platform, encode_resp)
        }
    }
}
