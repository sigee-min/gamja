#![forbid(unsafe_code)]
//! Direct Console UI & 2-step Admin Op handlers enforcing `ConsoleAdminOp::requirement()` via `Authorizer`.

use super::{
    AdminRouterState,
    codec::{
        bytes_response, parse_as_of_header, parse_json, parse_query, read_json_body,
        reject_as_of_for_unsupported_endpoint,
    },
};
use crate::{
    admin::ops::{AdminOpExecuteRequest, AdminOpPreviewRequest},
    shared::{
        auth_gate::{ConsoleHttpAuth, authorize_http_caller, require_authorized},
        error_mapper::ApiResult,
    },
};
use bytes::Bytes;
use http::{HeaderValue, Method, Request, Response, StatusCode};
use hyper::body::Incoming;
use model::{Error, Result};

use super::codec::RouterBoxBody as BoxBody;

pub(super) fn is_console_ui_api_route(path: &str) -> bool {
    matches!(
        path,
        "/console/api/snapshot"
            | "/console/api/cluster/snapshot"
            | "/console/api/placement/preview"
            | "/console/api/admin/audit"
            | "/console/api/admin/ops/preview"
            | "/console/api/admin/ops"
    )
}

impl AdminRouterState {
    pub(super) async fn handle_console_ui_api(
        &self,
        req: Request<Incoming>,
    ) -> ApiResult<Response<BoxBody>> {
        let session = authorize_http_caller(
            &self.authority,
            &self.cfg.security_sync,
            req.method(),
            req.headers(),
            &self.cfg.public_origin,
        )
        .await?;
        let path = req.uri().path().to_owned();
        let query = req.uri().query().unwrap_or("").to_owned();
        let as_of_hdr = parse_as_of_header(req.headers())?;
        reject_as_of_for_unsupported_endpoint(req.method(), as_of_hdr)?;
        crate::router::enforce_route_requirement(
            &self.authority,
            &session,
            req.method(),
            &path,
            &query,
        )
        .await?;

        let json_ct = HeaderValue::from_static("application/json; charset=utf-8");
        match (req.method(), path.as_str()) {
            (&Method::GET, "/console/api/snapshot") => {
                let bytes = self.console_ui.snapshot().await?;
                Ok(bytes_response(StatusCode::OK, json_ct, Bytes::from(bytes)))
            }
            (&Method::GET, "/console/api/cluster/snapshot") => {
                let bytes = self.console_ui.cluster_snapshot().await?;
                Ok(bytes_response(StatusCode::OK, json_ct, Bytes::from(bytes)))
            }
            (&Method::GET, "/console/api/admin/audit") => {
                let (after_seq, limit) = parse_audit_query(&query)?;
                let bytes = self.console_ui.audit_log(after_seq, limit).await?;
                Ok(bytes_response(StatusCode::OK, json_ct, Bytes::from(bytes)))
            }
            (&Method::POST, "/console/api/placement/preview") => {
                let body = read_json_body(req).await?;
                let bytes = self.console_ui.preview_placement(body.to_vec()).await?;
                Ok(bytes_response(StatusCode::OK, json_ct, Bytes::from(bytes)))
            }
            (&Method::POST, "/console/api/admin/ops/preview") => {
                let body = read_json_body(req).await?;
                let bytes = self.dispatch_admin_op(&session, body, false).await?;
                Ok(bytes_response(StatusCode::OK, json_ct, Bytes::from(bytes)))
            }
            (&Method::POST, "/console/api/admin/ops") => {
                let body = read_json_body(req).await?;
                let bytes = self.dispatch_admin_op(&session, body, true).await?;
                Ok(bytes_response(StatusCode::OK, json_ct, Bytes::from(bytes)))
            }
            _ => Err(Error::NotFound.into()),
        }
    }

    async fn dispatch_admin_op(
        &self,
        session: &ConsoleHttpAuth,
        body: Bytes,
        execute: bool,
    ) -> ApiResult<Vec<u8>> {
        let op = if execute {
            parse_json::<AdminOpExecuteRequest>(&body)?.op
        } else {
            parse_json::<AdminOpPreviewRequest>(&body)?.op
        };
        let (action, _) = op.requirement();
        let resource = op.resource_arn();
        require_authorized(
            &self.authority,
            session,
            action,
            &resource,
            "admin operation denied by IAM policy",
        )
        .await?;
        let sid = console_session_id(session);
        let actor = session.principal.clone();
        if execute {
            Ok(self
                .console_ui
                .execute_admin_op(actor, sid, body.to_vec())
                .await?)
        } else {
            Ok(self
                .console_ui
                .preview_admin_op(actor, sid, body.to_vec())
                .await?)
        }
    }
}

fn console_session_id(session: &ConsoleHttpAuth) -> String {
    if !session.cookie.is_empty() {
        return session.cookie.clone();
    }
    session.signing_access_key.clone().unwrap_or_default()
}

fn parse_audit_query(query: &str) -> Result<(u64, usize)> {
    let params = parse_query(query)?;
    let after_seq = params
        .get("after_seq")
        .map(|v| v.parse::<u64>())
        .transpose()
        .map_err(|_| Error::InvalidArgument("invalid audit after_seq".into()))?
        .unwrap_or(0);
    let limit = params
        .get("limit")
        .map(|v| v.parse::<usize>())
        .transpose()
        .map_err(|_| Error::InvalidArgument("invalid audit limit".into()))?
        .unwrap_or(64);
    if limit == 0 || limit > 256 {
        return Err(Error::InvalidArgument("audit limit outside 1..=256".into()));
    }
    Ok((after_seq, limit))
}
