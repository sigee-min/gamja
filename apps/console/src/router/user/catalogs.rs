#![forbid(unsafe_code)]
//! IAM- and owner-scoped User Portal catalog routes
//! (`/console/api/user/{projections,autorag}*`).

use super::{
    super::{
        UserRouterState,
        catalog_codec::{
            ReplayAutoRagDlqBody, parse_delete_policy_id, parse_delete_projection_id,
            parse_dlq_get_policy_id, parse_dlq_limit, parse_dlq_replay_policy_id,
        },
        codec::{parse_json, parse_optional_json, parse_query, query_param, to_val},
    },
    UserHttpAuth,
};
use crate::{
    autorag_ops::parse_upsert_autorag_payload, projection_ops::parse_create_projection_payload,
    user_ops::ApiResult,
};
use contracts::auto_rag::validate_policy_id;
use model::Error;

impl UserRouterState {
    pub(super) async fn handle_user_projections(
        &self,
        auth: &UserHttpAuth,
        is_get: bool,
        is_post: bool,
        path: &str,
        query: &str,
        body_bytes: &[u8],
    ) -> ApiResult<serde_json::Value> {
        match (is_get, is_post, path) {
            (true, false, "/console/api/user/projections") => {
                let params = parse_query(query)?;
                let source_kind = query_param(&params, "source_kind");
                let list = self
                    .user_ops
                    .user_list_projections(auth, source_kind)
                    .await?;
                Ok(serde_json::json!({ "projections": list }))
            }
            (
                false,
                true,
                "/console/api/user/projections" | "/console/api/user/projections/create",
            ) => {
                let (req, explicit_rbac) =
                    parse_create_projection_payload(body_bytes, &auth.principal)?;
                Ok(to_val(
                    self.user_ops
                        .user_create_projection(auth, req, explicit_rbac)
                        .await?,
                )?)
            }
            (false, true, p)
                if p.starts_with("/console/api/user/projections/") && p.ends_with("/delete") =>
            {
                let projection_id =
                    parse_delete_projection_id(p, "/console/api/user/projections/", body_bytes)?;
                self.user_ops
                    .user_delete_projection(auth, &projection_id)
                    .await?;
                Ok(serde_json::json!({
                    "deleted": true,
                    "projection_id": projection_id,
                }))
            }
            _ => Err(Error::NotFound.into()),
        }
    }

    pub(super) async fn handle_user_autorag(
        &self,
        auth: &UserHttpAuth,
        is_get: bool,
        is_post: bool,
        path: &str,
        query: &str,
        body_bytes: &[u8],
    ) -> ApiResult<serde_json::Value> {
        match (is_get, is_post, path) {
            (false, true, p) if p.starts_with("/console/api/user/autorag/provider/") => {
                use contracts::{
                    embedding::{ProviderRequest::*, validate_provider_id},
                    iam_actions::rag,
                };
                let request = parse_json(body_bytes)?;
                let (op, action, id) = match &request {
                    CreateEmbeddingProvider(spec) => {
                        ("create", rag::CREATE, spec.provider_id.as_str())
                    }
                    GetEmbeddingProvider { provider_id } => ("get", rag::GET, provider_id.as_str()),
                    ListEmbeddingProviders => ("list", rag::LIST, "*"),
                    DeleteEmbeddingProvider { provider_id } => {
                        ("delete", rag::DELETE, provider_id.as_str())
                    }
                };
                if p.strip_prefix("/console/api/user/autorag/provider/") != Some(op) {
                    return Err(Error::Unauthorized.into());
                }
                if action != rag::LIST {
                    validate_provider_id(id)?;
                }
                let account =
                    crate::shared::auth_gate::resolve_caller_namespace(&self.authority, auth)
                        .await?;
                let arn = contracts::authz::Arn::rag_provider(&self.function_region, &account, id)
                    .to_gamja_arn();
                crate::shared::auth_gate::require_authorized(
                    &self.authority,
                    auth,
                    action,
                    &arn,
                    "embedding provider access denied",
                )
                .await?;
                if let CreateEmbeddingProvider(spec) = &request {
                    spec.validate(&account)?;
                    if let Some(reference) = spec.credentials() {
                        crate::shared::auth_gate::authorize_provider_secret(
                            &self.authority,
                            auth,
                            &account,
                            reference,
                        )
                        .await?;
                    }
                }
                Ok(to_val(
                    self.user_ops
                        .catalogs
                        .autorag
                        .providers(&account, request)?,
                )?)
            }
            (true, false, "/console/api/user/autorag") => {
                let params = parse_query(query)?;
                let bucket = query_param(&params, "bucket");
                let policies = self.user_ops.user_list_autorag(auth, bucket).await?;
                Ok(serde_json::json!({ "policies": policies }))
            }
            (true, false, p)
                if p.starts_with("/console/api/user/autorag/") && p.ends_with("/dlq") =>
            {
                let policy_id = parse_dlq_get_policy_id(p, "/console/api/user/autorag/")?;
                let params = parse_query(query)?;
                let limit = parse_dlq_limit(&params)?;
                let after = query_param(&params, "after");
                let page = self
                    .user_ops
                    .user_list_autorag_dlq(auth, &policy_id, limit, after)
                    .await?;
                Ok(serde_json::json!({
                    "policy_id": policy_id,
                    "entries": page.entries,
                    "next_cursor": page.next_cursor,
                }))
            }
            (true, false, p) if p.starts_with("/console/api/user/autorag/") => {
                let policy_id = p.trim_start_matches("/console/api/user/autorag/");
                validate_policy_id(policy_id)?;
                Ok(to_val(
                    self.user_ops
                        .user_get_autorag_status(auth, policy_id)
                        .await?,
                )?)
            }
            (
                false,
                true,
                "/console/api/user/autorag"
                | "/console/api/user/autorag/create"
                | "/console/api/user/autorag/upsert",
            ) => {
                let req = parse_upsert_autorag_payload(body_bytes)?;
                Ok(to_val(self.user_ops.user_upsert_autorag(auth, req).await?)?)
            }
            (false, true, p)
                if p.starts_with("/console/api/user/autorag/") && p.ends_with("/delete") =>
            {
                let policy_id =
                    parse_delete_policy_id(p, "/console/api/user/autorag/", body_bytes)?;
                self.user_ops.user_delete_autorag(auth, &policy_id).await?;
                Ok(serde_json::json!({
                    "deleted": true,
                    "policy_id": policy_id,
                }))
            }
            (false, true, p)
                if p.starts_with("/console/api/user/autorag/") && p.ends_with("/dlq/replay") =>
            {
                let policy_id = parse_dlq_replay_policy_id(p, "/console/api/user/autorag/")?;
                let body: ReplayAutoRagDlqBody = parse_optional_json(body_bytes)?;
                Ok(to_val(
                    self.user_ops
                        .user_replay_autorag_dlq(auth, &policy_id, body.entry_id.as_deref())
                        .await?,
                )?)
            }
            _ => Err(Error::NotFound.into()),
        }
    }
}
