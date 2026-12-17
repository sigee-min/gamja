//! Single typed contract and server handlers for `/v1/agent/{status,telemetry,admin}`
//! (`contracts::agent::AgentAdmin`, commands `90..=100`).

use super::{ResponseBody, ServerState, dispatch::RpcRequest, work};
use crate::{
    rpc::frame::QosTier,
    wire::{Decoder, Encoder},
};
use contracts::agent::AgentAdmin;
use hyper::Response;
use model::{Error, io::Class};
use std::sync::Arc;

pub(crate) const PATH_STATUS: &str = "/v1/agent/status";
pub(crate) const PATH_TELEMETRY: &str = "/v1/agent/telemetry";
pub(crate) const PATH_ADMIN: &str = "/v1/agent/admin";

macro_rules! for_each_agent_op {
    ($cb:ident) => {
        $cb! {
            readonly {
                90, status, PATH_STATUS, Status => contracts::agent::AgentStatus;
                91, telemetry, PATH_TELEMETRY, Telemetry => contracts::agent::AgentTelemetry;
                92, replication_status, PATH_TELEMETRY, Status | Telemetry => Option<contracts::replication::ReplicationStatus>;
            }
            admin {
                93, trigger_online_gc, P2, Background, validated contracts::agent::OnlineGcRequest => contracts::agent::OnlineGcReport;
                94, trigger_reconcile, P2, Background, empty => contracts::replication::ReconcileReport;
                95, set_node_state, P0, Control, validated contracts::agent::NodeStateRequest => contracts::agent::NodeState;
                96, planned_step_down, P0, Control, validated contracts::agent::StepDownRequest => contracts::agent::StepDownReply;
                97, promote_term, P0, Control, validated contracts::agent::PromoteTermRequest => contracts::agent::PromoteTermReply;
                98, seal_segment, P2, Background, validated contracts::agent::SealSegmentRequest => contracts::agent::SealSegmentReport;
                99, analyze_capacity, P2, Background, empty => contracts::agent::CapacityAnalysisDto;
                100, device_op, P0, Background, raw contracts::agent::DeviceOpRequest => contracts::agent::DeviceOpOutcome;
            }
        }
    };
}
pub(crate) use for_each_agent_op;

#[derive(Clone, Copy)]
enum ReadOnlyRoute {
    Status,
    Telemetry,
    Other,
}

macro_rules! dispatch_agent_ops {
    (
        readonly { $( $ro_cmd:literal, $ro_fn:ident, $ro_path:ident, $( $ro_route:ident )|* => $ro_resp:ty; )* }
        admin { $( $ad_cmd:literal, $ad_fn:ident, $ad_qos:ident, $ad_class:ident, $ad_mode:ident $( $ad_req:ty )? => $ad_resp:ty; )* }
    ) => {
        pub(crate) fn admin_qos(cmd: u8) -> QosTier {
            match cmd {
                $( $ad_cmd => QosTier::$ad_qos, )*
                _ => QosTier::P0,
            }
        }

        fn dispatch_read_only(
            route: ReadOnlyRoute,
            cmd: u8,
            service: &dyn AgentAdmin,
        ) -> model::Result<Vec<u8>> {
            match (route, cmd) {
                $( ( $( ReadOnlyRoute::$ro_route )|*, $ro_cmd ) => Encoder::json_response(&service.$ro_fn()?), )*
                _ => Err(Error::InvalidArgument(
                    "unknown or disallowed read-only agent RPC command".into(),
                )),
            }
        }

        fn dispatch_admin(
            cmd: u8,
            mut d: Decoder<'_>,
            service: &dyn AgentAdmin,
        ) -> model::Result<Vec<u8>> {
            match cmd {
                $( $ad_cmd => dispatch_admin_one!($ad_fn, $ad_class, $ad_mode $( $ad_req )?, d, service), )*
                _ => Err(Error::InvalidArgument("unknown agent admin RPC command".into())),
            }
        }
    };
}

macro_rules! dispatch_admin_one {
    ($fn:ident, $class:ident, empty, $d:ident, $svc:ident) => {{
        $d.finish()?;
        let out = run_in_class(Class::$class, || $svc.$fn())?;
        Encoder::json_response(&out)
    }};
    ($fn:ident, $class:ident, raw $req:ty, $d:ident, $svc:ident) => {{
        let req: $req = $d.json_request()?;
        $d.finish()?;
        let out = run_in_class(Class::$class, || $svc.$fn(req))?;
        Encoder::json_response(&out)
    }};
    ($fn:ident, $class:ident, validated $req:ty, $d:ident, $svc:ident) => {{
        let req: $req = $d.json_request()?;
        $d.finish()?;
        req.validate()?;
        let out = run_in_class(Class::$class, || $svc.$fn(req))?;
        Encoder::json_response(&out)
    }};
}

fn run_in_class<T>(class: Class, f: impl FnOnce() -> model::Result<T>) -> model::Result<T> {
    if matches!(class, Class::Background) {
        model::io::with_class(Class::Background, f)
    } else {
        f()
    }
}

for_each_agent_op!(dispatch_agent_ops);

pub(super) async fn read_only(
    request: RpcRequest,
    service: Arc<dyn AgentAdmin>,
    state: &ServerState,
) -> Response<ResponseBody> {
    let route = match request.path() {
        PATH_STATUS => ReadOnlyRoute::Status,
        PATH_TELEMETRY => ReadOnlyRoute::Telemetry,
        _ => ReadOnlyRoute::Other,
    };
    work::message_class(request.into_body(), state, Class::Control, move |bytes| {
        let (cmd, d) = Decoder::request(bytes)?;
        d.finish()?;
        dispatch_read_only(route, cmd, service.as_ref())
    })
    .await
}

pub(super) async fn admin(
    request: RpcRequest,
    service: Arc<dyn AgentAdmin>,
    state: &ServerState,
) -> Response<ResponseBody> {
    work::message_class(request.into_body(), state, Class::Control, move |bytes| {
        let (cmd, d) = Decoder::request(bytes)?;
        dispatch_admin(cmd, d, service.as_ref())
    })
    .await
}
