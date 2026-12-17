//! Diagnostics and upgrade planning handlers.

use super::{OPS_ADMIN_ROLES, OPS_READ_ROLES, require_read};
use crate::{
    api::{dispatch_with_roles, error_response, ok_json, propose_error_response, require_roles},
    consensus::{ConsensusEngine, ReadConsistency},
    ops_telemetry,
    svc::ops as ops_svc,
};
use std::sync::Arc;
use transport::{
    ControllerHttpRequest, ControllerHttpResponse,
    control::{TelemetryQueryRequest, UpgradeTargetRequest},
};

pub(crate) async fn handle_telemetry(
    consensus: &Arc<ConsensusEngine>,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    if let Err(resp) = require_roles(req.peer_principal(), OPS_READ_ROLES) {
        return resp;
    }
    let body: TelemetryQueryRequest =
        match transport::http_json::parse_optional_json_body(&req.body) {
            Ok(v) => v,
            Err(err) => return error_response(err),
        };
    if let Err(resp) = require_read(consensus, ReadConsistency::Linearizable).await {
        return resp;
    }
    match ops_telemetry::build_cluster_telemetry(consensus, body.window) {
        Ok(summary) => ok_json(&summary),
        Err(err) => error_response(err),
    }
}

pub(crate) async fn handle_upgrade_plan(
    consensus: &Arc<ConsensusEngine>,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    if let Err(resp) = require_roles(req.peer_principal(), OPS_ADMIN_ROLES) {
        return resp;
    }
    let body: UpgradeTargetRequest = match transport::http_json::parse_json_body(&req.body) {
        Ok(v) => v,
        Err(err) => return error_response(err),
    };
    if let Err(err) = body.validate() {
        return error_response(err);
    }
    if let Err(resp) = require_read(consensus, ReadConsistency::Linearizable).await {
        return resp;
    }
    match ops_svc::build_upgrade_plan(consensus, &body.target_version) {
        Ok(plan) => ok_json(&plan),
        Err(err) => error_response(err),
    }
}

pub(crate) async fn handle_upgrade_verify(
    consensus: &Arc<ConsensusEngine>,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    let consensus = Arc::clone(consensus);
    dispatch_with_roles(
        req,
        OPS_ADMIN_ROLES,
        "upgrade verify worker failed",
        move |peer, body: UpgradeTargetRequest| {
            if let Err(err) = body.validate() {
                return error_response(err);
            }
            match ops_svc::verify_and_activate_upgrade(&consensus, &peer, &body.target_version) {
                Ok(report) => ok_json(&report),
                Err(err) => propose_error_response(err),
            }
        },
    )
    .await
}
