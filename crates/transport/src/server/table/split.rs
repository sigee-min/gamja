use super::{TableServices, elapsed_ns_since, run_table_message};
use crate::{
    metrics::RpcMetrics,
    server::{ResponseBody, ServerState, dispatch::RpcRequest},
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
    run_table_message(
        request,
        state,
        Class::Background,
        max_bytes,
        None,
        move |st, services, bytes| {
            dispatch_split(
                controller,
                services,
                bytes,
                &st.rpc_metrics,
                st.services.control.agent_admin.as_deref(),
            )
        },
    )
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
    if matches!(req, table_wire::TableSplitRequest::Publication { .. }) && !controller {
        return Err(Error::Unauthorized);
    }
    let start = Instant::now();
    let (is_seal, res) = dispatch_split_op(split.as_ref(), req);
    let elapsed_ns = elapsed_ns_since(start);
    metrics
        .table()
        .record_split(res.is_ok(), is_seal, elapsed_ns);
    table_wire::encode_split_response(&res?)
}

macro_rules! dispatch_table_split_ops {
    ($(
        $tag:literal => $req_var:ident, $method:ident ( $( $arg:ident : $mode:ident $port_ty:ty => $wire_ty:ty ),* $(,)? )
        $( => resp $resp_var:ident($resp_wire_ty:ty $(=> $resp_port_ty:ty)?) )?
        | $exec_kind:ident $(($($exec_args:tt)*))?;
    )*) => {
        fn dispatch_split_op(
            split: &dyn super::TableSplitPort,
            req: table_wire::TableSplitRequest,
        ) -> (bool, Result<table_wire::TableSplitResponse>) {
            match req {
                $(
                    table_wire::TableSplitRequest::$req_var { $( $arg, )* } => {
                        dispatch_table_split_ops!(
                            @exec $exec_kind $(($($exec_args)*))?;
                            split.$method($( dispatch_table_split_ops!(@from_wire $mode, $arg) ),*)
                                .map(|v| dispatch_table_split_ops!(@to_resp v $(, $resp_var, $resp_wire_ty $(=> $resp_port_ty)?)?))
                        )
                    }
                )*
            }
        }
    };
    (@from_wire val, $a:ident) => { $a };
    (@from_wire clone, $a:ident) => { &$a };
    (@from_wire boxed, $a:ident) => { &$a };
    (@from_wire bytes, $a:ident) => { &$a };
    (@from_wire opt_bytes, $a:ident) => { $a.as_deref() };
    (@from_wire page_u32, $a:ident) => { $a as usize };
    (@to_resp $v:ident) => {{ let () = $v; table_wire::TableSplitResponse::Ack }};
    (@to_resp $v:ident, $rv:ident, $_w:ty) => { table_wire::TableSplitResponse::$rv($v) };
    (@to_resp $v:ident, $rv:ident, $w:ty => $_p:ty) => { table_wire::TableSplitResponse::$rv($v as $w) };
    (@exec plain; $call:expr) => { (false, $call) };
    (@exec control; $call:expr) => { (false, model::io::with_class(Class::Control, || $call)) };
    (@exec op_id($id:ident $(.$field:ident)?, $label:literal); $call:expr) => {
        (false, require_nonzero_op_id($id $(.$field)?, $label).and_then(|()| $call))
    };
    (@exec seal($id:ident $(.$field:ident)?, $label:literal); $call:expr) => {
        (true, require_nonzero_op_id($id $(.$field)?, $label).and_then(|()| $call))
    };
}
table_wire::for_each_split_op!(dispatch_table_split_ops);

fn require_nonzero_op_id(op_id: u64, op: &'static str) -> Result<()> {
    if op_id == 0 {
        return Err(Error::InvalidArgument(
            format!("split {op} RPC requires a nonzero op_id").into(),
        ));
    }
    Ok(())
}
