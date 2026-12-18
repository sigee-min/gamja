#![forbid(unsafe_code)]
//! Admin Console unscoped Auto-RAG policy handlers (`/console/api/admin/autorag*`).

use super::{
    AdminRouterState,
    catalog_codec::{ReplayAutoRagDlqBody, parse_dlq_limit},
    codec::{parse_optional_json, parse_query, query_param, to_val},
    requirements_admin::AdminHandler,
};
use crate::autorag_ops::parse_upsert_autorag_payload;
use contracts::auto_rag::validate_policy_id;
use model::Error;

impl AdminRouterState {
    pub(super) async fn handle_admin_autorag_route(
        &self,
        handler: AdminHandler,
        seg: Option<&str>,
        query: &str,
        body: &[u8],
        caller: &crate::shared::auth_gate::ConsoleHttpAuth,
    ) -> model::Result<serde_json::Value> {
        use AdminHandler::*;
        let autorag = &self.catalogs.autorag;
        match handler {
            AutoRagList => {
                let params = parse_query(query)?;
                let policies = autorag.list_statuses(
                    query_param(&params, "bucket"),
                    query_param(&params, "policy_id"),
                )?;
                Ok(serde_json::json!({ "policies": policies }))
            }
            AutoRagDlqList => {
                let params = parse_query(query)?;
                to_val(autorag.list_dlq(
                    query_param(&params, "policy_id"),
                    parse_dlq_limit(&params)?,
                    query_param(&params, "after"),
                )?)
            }
            AutoRagDlqGet => {
                let policy_id = seg.ok_or(Error::NotFound)?;
                validate_policy_id(policy_id)?;
                let params = parse_query(query)?;
                let page = autorag.list_dlq(
                    Some(policy_id),
                    parse_dlq_limit(&params)?,
                    query_param(&params, "after"),
                )?;
                Ok(serde_json::json!({
                    "policy_id": policy_id,
                    "entries": page.entries,
                    "next_cursor": page.next_cursor,
                }))
            }
            AutoRagGet => {
                let policy_id = seg.ok_or(Error::NotFound)?;
                validate_policy_id(policy_id)?;
                to_val(autorag.get_status(policy_id)?)
            }
            AutoRagUpsert => {
                let req = parse_upsert_autorag_payload(body)?;
                to_val(
                    autorag
                        .authorized_upsert(
                            &self.authority,
                            caller,
                            &req,
                            autorag.current(&req.policy_id)?,
                        )
                        .await?,
                )
            }
            AutoRagDelete => {
                let policy_id = seg.ok_or(Error::NotFound)?;
                validate_policy_id(policy_id)?;
                autorag.delete_policy(autorag.get_status(policy_id)?.policy)?;
                Ok(serde_json::json!({
                    "deleted": true,
                    "policy_id": policy_id,
                }))
            }
            AutoRagDlqReplay => {
                let policy_id = seg.ok_or(Error::NotFound)?;
                validate_policy_id(policy_id)?;
                let req: ReplayAutoRagDlqBody = parse_optional_json(body)?;
                to_val(autorag.replay_dlq(
                    autorag.get_status(policy_id)?.policy,
                    req.entry_id.as_deref(),
                )?)
            }
            _ => Err(Error::NotFound),
        }
    }
}
