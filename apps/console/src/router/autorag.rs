#![forbid(unsafe_code)]
//! Admin Console unscoped Auto-RAG policy routes (`/console/api/admin/autorag*`).

use super::{
    AdminRouterState,
    catalog_codec::{
        ReplayAutoRagDlqBody, parse_delete_policy_id, parse_dlq_get_policy_id, parse_dlq_limit,
        parse_dlq_replay_policy_id,
    },
    codec::{parse_optional_json, parse_query, query_param, to_val},
};
use crate::autorag_ops::parse_upsert_autorag_payload;
use contracts::auto_rag::validate_policy_id;
use model::Error;

impl AdminRouterState {
    pub(super) async fn handle_admin_autorag(
        &self,
        is_get: bool,
        is_post: bool,
        path: &str,
        query: &str,
        body_bytes: &[u8],
        caller: &crate::shared::auth_gate::ConsoleHttpAuth,
    ) -> model::Result<serde_json::Value> {
        let autorag = &self.catalogs.autorag;
        match (is_get, is_post, path) {
            (true, false, "/console/api/admin/autorag") => {
                let params = parse_query(query)?;
                let bucket = query_param(&params, "bucket");
                let policy_id = query_param(&params, "policy_id");
                let policies = autorag.list_statuses(bucket, policy_id)?;
                Ok(serde_json::json!({ "policies": policies }))
            }
            (true, false, "/console/api/admin/autorag/dlq") => {
                let params = parse_query(query)?;
                let policy_id = query_param(&params, "policy_id");
                let limit = parse_dlq_limit(&params)?;
                let after = query_param(&params, "after");
                to_val(autorag.list_dlq(policy_id, limit, after)?)
            }
            (true, false, p)
                if p.starts_with("/console/api/admin/autorag/") && p.ends_with("/dlq") =>
            {
                let policy_id = parse_dlq_get_policy_id(p, "/console/api/admin/autorag/")?;
                let params = parse_query(query)?;
                let limit = parse_dlq_limit(&params)?;
                let after = query_param(&params, "after");
                let page = autorag.list_dlq(Some(&policy_id), limit, after)?;
                Ok(serde_json::json!({
                    "policy_id": policy_id,
                    "entries": page.entries,
                    "next_cursor": page.next_cursor,
                }))
            }
            (true, false, p) if p.starts_with("/console/api/admin/autorag/") => {
                let policy_id = p.trim_start_matches("/console/api/admin/autorag/");
                validate_policy_id(policy_id)?;
                to_val(autorag.get_status(policy_id)?)
            }
            (
                false,
                true,
                "/console/api/admin/autorag"
                | "/console/api/admin/autorag/create"
                | "/console/api/admin/autorag/upsert",
            ) => {
                let req = parse_upsert_autorag_payload(body_bytes)?;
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
            (false, true, p)
                if p.starts_with("/console/api/admin/autorag/") && p.ends_with("/delete") =>
            {
                let policy_id =
                    parse_delete_policy_id(p, "/console/api/admin/autorag/", body_bytes)?;
                autorag.delete_policy(autorag.get_status(&policy_id)?.policy)?;
                Ok(serde_json::json!({
                    "deleted": true,
                    "policy_id": policy_id,
                }))
            }
            (false, true, p)
                if p.starts_with("/console/api/admin/autorag/") && p.ends_with("/dlq/replay") =>
            {
                let policy_id = parse_dlq_replay_policy_id(p, "/console/api/admin/autorag/")?;
                let body: ReplayAutoRagDlqBody = parse_optional_json(body_bytes)?;
                to_val(autorag.replay_dlq(
                    autorag.get_status(&policy_id)?.policy,
                    body.entry_id.as_deref(),
                )?)
            }
            _ => Err(Error::NotFound),
        }
    }
}
