#![forbid(unsafe_code)]
//! Guarded 2-step Admin Op execution and audit query parsing for `gamja-console-admin`.

use super::{
    AdminRouterState,
    codec::{parse_json, parse_query},
};
use crate::{
    admin::ops::{AdminOpExecuteRequest, AdminOpPreviewRequest},
    shared::{
        auth_gate::{ConsoleHttpAuth, require_authorized},
        error_mapper::ApiResult,
    },
};
use bytes::Bytes;
use model::{Error, Result};

impl AdminRouterState {
    pub(super) async fn dispatch_admin_op(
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
        let sid = if !session.cookie.is_empty() {
            session.cookie.clone()
        } else {
            session.signing_access_key.clone().unwrap_or_default()
        };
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

pub(super) fn parse_audit_query(query: &str) -> Result<(u64, usize)> {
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
