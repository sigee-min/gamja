use super::{TableServices, elapsed_ns_since};
use crate::{
    metrics::RpcMetrics,
    server::{ResponseBody, ServerState, dispatch::RpcRequest, reply_error, work},
    wire::table as table_wire,
};
use hyper::Response;
use model::{Error, Result, io::Class};
use std::{sync::Arc, time::Instant};

pub(in crate::server) async fn split(
    request: RpcRequest,
    state: &Arc<ServerState>,
) -> Response<ResponseBody> {
    let controller = request
        .peer
        .as_ref()
        .is_some_and(|p| p.principal().role == contracts::controller::PeerRole::Controller);
    let max_bytes =
        (state.config.max_stream_bytes).min(table_wire::MAX_SPLIT_FRAME_BYTES as u64) as usize;
    let (prepared, bytes) = match work::prepare_message_bounded(
        request.into_body(),
        state,
        Class::Background,
        max_bytes,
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
        dispatch_split(
            controller,
            services,
            &bytes,
            &state_c.rpc_metrics,
            state_c.services.control.agent_admin.as_deref(),
        )
    })
    .await
}

fn dispatch_split(
    controller: bool,
    services: &TableServices,
    bytes: &[u8],
    metrics: &RpcMetrics,
    admin: Option<&dyn contracts::agent::AgentAdmin>,
) -> Result<Vec<u8>> {
    let split = services.split.as_ref().ok_or(Error::InvalidArgument(
        "table split service is not mounted".into(),
    ))?;
    let (primary, req) = table_wire::decode_split_request(bytes)?;
    // Schema maintenance is also used independently of splits. Every transfer
    // checks the receiver before entering the table DDL or shard write locks.
    if primary.is_some()
        || !matches!(
            req,
            table_wire::TableSplitRequest::SyncTableSchema { .. }
                | table_wire::TableSplitRequest::DropTableSchema { .. }
        )
    {
        let status = admin.map(|a| a.replication_status()).transpose()?.flatten();
        match (primary, status) {
            (None, None) => {}
            (Some(p), Some(s))
                if !s.fenced
                    && s.role == contracts::replication::ReplicaRole::Primary
                    && s.group == p.group
                    && s.replica == p.leader
                    && s.term == p.term => {}
            _ => {
                return Err(Error::conflict(
                    "split RPC requires the current group primary and term",
                ));
            }
        }
    }
    let start = Instant::now();
    let (is_seal, res) = match req {
        table_wire::TableSplitRequest::Publication(bytes) => {
            if !controller {
                return Err(Error::Unauthorized);
            }
            (
                false,
                model::io::with_class(Class::Control, || split.table_publication(&bytes))
                    .map(table_wire::TableSplitResponse::Publication),
            )
        }
        table_wire::TableSplitRequest::FindMedianSplitKey {
            table_id,
            start_pk,
            end_pk,
        } => (
            false,
            split
                .find_median_split_key(table_id, &start_pk, end_pk.as_deref())
                .map(table_wire::TableSplitResponse::MedianSplitKey),
        ),
        table_wire::TableSplitRequest::ExportRangeSnapshot {
            table_id,
            start_pk,
            end_pk,
        } => (
            false,
            split
                .export_range_snapshot(table_id, &start_pk, end_pk.as_deref())
                .map(table_wire::TableSplitResponse::RangeSnapshot),
        ),
        table_wire::TableSplitRequest::ExportRangeSnapshotPage {
            table_id,
            start_pk,
            end_pk,
            after_key,
            max_page_bytes,
        } => (
            false,
            split
                .export_range_snapshot_page(
                    table_id,
                    &start_pk,
                    end_pk.as_deref(),
                    after_key.as_deref(),
                    max_page_bytes as usize,
                )
                .map(
                    |(bytes, next_after_key)| table_wire::TableSplitResponse::RangeSnapshotPage {
                        bytes,
                        next_after_key,
                    },
                ),
        ),
        table_wire::TableSplitRequest::ImportRangeSnapshot { bytes, op_id } => (
            false,
            require_nonzero_op_id(op_id, "import").and_then(|()| {
                split
                    .import_range_snapshot(&bytes, op_id)
                    .map(|rows| table_wire::TableSplitResponse::ImportedRows(rows as u64))
            }),
        ),
        table_wire::TableSplitRequest::Gsi(req) => (
            false,
            require_nonzero_op_id(req.op_id, "index").and_then(|()| {
                split
                    .split_gsi(&req)
                    .map(table_wire::TableSplitResponse::Gsi)
            }),
        ),
        table_wire::TableSplitRequest::SealSplitRange(req) => (
            true,
            require_nonzero_op_id(req.op_id, "seal").and_then(|()| {
                split
                    .seal_split_range(&req)
                    .map(table_wire::TableSplitResponse::SealedEpoch)
            }),
        ),
        table_wire::TableSplitRequest::PurgeFencedOutSplitRange(req) => (
            false,
            require_nonzero_op_id(req.op_id, "purge").and_then(|()| {
                split
                    .purge_fenced_out_split_range(&req)
                    .map(table_wire::TableSplitResponse::PurgedPage)
            }),
        ),
        table_wire::TableSplitRequest::SyncTableSchema { schema } => (
            false,
            model::io::with_class(Class::Control, || split.sync_table_schema(&schema))
                .map(|()| table_wire::TableSplitResponse::Ack),
        ),
        table_wire::TableSplitRequest::DropTableSchema { table_id } => (
            false,
            model::io::with_class(Class::Control, || split.drop_table_schema(table_id))
                .map(|()| table_wire::TableSplitResponse::Ack),
        ),
    };
    let elapsed_ns = elapsed_ns_since(start);
    metrics
        .table()
        .record_split(res.is_ok(), is_seal, elapsed_ns);
    table_wire::encode_split_response(&res?)
}

fn require_nonzero_op_id(op_id: u64, op: &'static str) -> Result<()> {
    if op_id == 0 {
        return Err(Error::InvalidArgument(
            format!("split {op} RPC requires a nonzero op_id").into(),
        ));
    }
    Ok(())
}
