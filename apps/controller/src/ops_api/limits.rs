//! Diagnostics, runtime limits, tenant quotas, ILM/backup policies, and external auth routes.

use super::{
    OPS_ADMIN_ROLES, OPS_CONSOLE_ONLY_ROLES, OPS_READ_ROLES,
    mutations::{
        handle_rotate_scim_token, handle_upsert_external_auth, handle_upsert_ilm,
        handle_upsert_quota, handle_upsert_schedule,
    },
    require_read, require_readable,
};
use crate::{
    api::{
        dispatch_with_roles, error_json, error_response, ok_json, ok_json_arcs,
        propose_error_response, require_roles, run_blocking,
    },
    consensus::{ConsensusEngine, ReadConsistency},
    ops_telemetry,
    svc::ops as ops_svc,
};
use contracts::ops::{ControllerExternalAuthUpsertReq, IlmPolicy, SnapshotSchedule, TenantQuota};
use std::sync::Arc;
use transport::{
    ControllerHttpRequest, ControllerHttpResponse,
    control::{TelemetryQueryRequest, UpgradeTargetRequest},
};

pub(super) async fn handle_ops_diagnostics_routes(
    consensus: &Arc<ConsensusEngine>,
    path: &str,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    match path {
        "/v1/ctrl/ops/telemetry" => {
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
        "/v1/ctrl/ops/doctor" => {
            if let Err(resp) = require_readable(consensus, &req, OPS_ADMIN_ROLES).await {
                return resp;
            }
            let consensus = consensus.clone();
            run_blocking(
                "doctor worker failed",
                move || match ops_svc::build_doctor_report(&consensus) {
                    Ok(report) => ok_json(&report),
                    Err(err) => error_response(err),
                },
            )
            .await
        }
        "/v1/ctrl/ops/preflight" => {
            if let Err(resp) = require_readable(consensus, &req, OPS_ADMIN_ROLES).await {
                return resp;
            }
            let consensus = consensus.clone();
            run_blocking(
                "preflight worker failed",
                move || match ops_svc::build_preflight_report(&consensus) {
                    Ok(report) => ok_json(&report),
                    Err(err) => error_response(err),
                },
            )
            .await
        }
        "/v1/ctrl/ops/topology/plan" => {
            if let Err(resp) = require_readable(consensus, &req, OPS_READ_ROLES).await {
                return resp;
            }
            match ops_svc::build_topology_plan(consensus) {
                Ok(plan) => ok_json(&plan),
                Err(err) => error_response(err),
            }
        }
        "/v1/ctrl/ops/upgrade/plan" => {
            if let Err(resp) = require_roles(req.peer_principal(), OPS_ADMIN_ROLES) {
                return resp;
            }
            let body: UpgradeTargetRequest = match transport::http_json::parse_json_body(&req.body)
            {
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
        "/v1/ctrl/ops/upgrade/verify" => {
            let consensus = consensus.clone();
            dispatch_with_roles(
                req,
                OPS_ADMIN_ROLES,
                "upgrade verify worker failed",
                move |peer, body: UpgradeTargetRequest| {
                    if let Err(err) = body.validate() {
                        return error_response(err);
                    }
                    match ops_svc::verify_and_activate_upgrade(
                        &consensus,
                        &peer,
                        &body.target_version,
                    ) {
                        Ok(report) => ok_json(&report),
                        Err(err) => propose_error_response(err),
                    }
                },
            )
            .await
        }
        "/v1/ctrl/ops/runtime-limits" => {
            if let Err(resp) = require_readable(consensus, &req, OPS_READ_ROLES).await {
                return resp;
            }
            ok_json(&consensus.store().runtime_limits())
        }
        _ => error_json(404, "unknown controller ops API path"),
    }
}

pub(super) async fn handle_ops_policy_routes(
    consensus: &Arc<ConsensusEngine>,
    path: &str,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    match path {
        "/v1/ctrl/ops/quotas/upsert" => {
            let consensus = consensus.clone();
            dispatch_with_roles(
                req,
                OPS_ADMIN_ROLES,
                "quota upsert worker failed",
                move |peer, body: TenantQuota| handle_upsert_quota(&consensus, peer, body),
            )
            .await
        }
        "/v1/ctrl/ops/quotas/list" => {
            if let Err(resp) = require_readable(consensus, &req, OPS_READ_ROLES).await {
                return resp;
            }
            match consensus.store().list_tenant_quotas() {
                Ok(quotas) => ok_json_arcs(&quotas),
                Err(err) => error_response(err),
            }
        }
        "/v1/ctrl/ops/ilm/upsert" => {
            let consensus = consensus.clone();
            dispatch_with_roles(
                req,
                OPS_ADMIN_ROLES,
                "ilm upsert worker failed",
                move |peer, body: IlmPolicy| handle_upsert_ilm(&consensus, peer, body),
            )
            .await
        }
        "/v1/ctrl/ops/ilm/list" => {
            if let Err(resp) = require_readable(consensus, &req, OPS_READ_ROLES).await {
                return resp;
            }
            match consensus.store().list_ilm_policies() {
                Ok(policies) => ok_json_arcs(&policies),
                Err(err) => error_response(err),
            }
        }
        "/v1/ctrl/ops/backups/schedule/upsert" => {
            let consensus = consensus.clone();
            dispatch_with_roles(
                req,
                OPS_ADMIN_ROLES,
                "backup schedule upsert worker failed",
                move |peer, body: SnapshotSchedule| handle_upsert_schedule(&consensus, peer, body),
            )
            .await
        }
        "/v1/ctrl/ops/backups/schedule/list" => {
            if let Err(resp) = require_readable(consensus, &req, OPS_READ_ROLES).await {
                return resp;
            }
            match consensus.store().list_snapshot_schedules() {
                Ok(schedules) => ok_json_arcs(&schedules),
                Err(err) => error_response(err),
            }
        }
        _ => error_json(404, "unknown controller ops API path"),
    }
}

pub(super) async fn handle_ops_auth_routes(
    consensus: &Arc<ConsensusEngine>,
    path: &str,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    match path {
        "/v1/ctrl/ops/auth/get" => {
            if let Err(resp) = require_readable(consensus, &req, OPS_ADMIN_ROLES).await {
                return resp;
            }
            ok_json(&consensus.store().external_auth_config())
        }
        "/v1/ctrl/ops/auth/runtime" => {
            if let Err(resp) = require_readable(consensus, &req, OPS_CONSOLE_ONLY_ROLES).await {
                return resp;
            }
            ok_json(&consensus.store().external_auth_runtime_config())
        }
        "/v1/ctrl/ops/auth/upsert" => {
            let consensus = consensus.clone();
            dispatch_with_roles(
                req,
                OPS_ADMIN_ROLES,
                "external auth upsert worker failed",
                move |peer, body: ControllerExternalAuthUpsertReq| {
                    handle_upsert_external_auth(&consensus, peer, body)
                },
            )
            .await
        }
        "/v1/ctrl/ops/auth/scim/rotate" => {
            let consensus = consensus.clone();
            dispatch_with_roles(
                req,
                OPS_ADMIN_ROLES,
                "scim token rotate worker failed",
                move |peer, _: serde_json::Value| handle_rotate_scim_token(&consensus, peer),
            )
            .await
        }
        _ => error_json(404, "unknown controller ops API path"),
    }
}
