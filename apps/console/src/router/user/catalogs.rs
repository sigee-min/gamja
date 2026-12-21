#![forbid(unsafe_code)]
//! IAM- and owner-scoped User Portal catalog handlers
//! (`/console/api/user/{projections,autorag}*`).

use super::{
    super::{
        UserRouterState,
        catalog_codec::{ReplayAutoRagDlqBody, parse_dlq_limit},
        codec::{parse_json, parse_optional_json, parse_query, query_param, to_val},
    },
    UserRouteCtx,
};
use crate::{
    autorag_ops::parse_upsert_autorag_payload,
    projection_ops::parse_create_projection_payload,
    shared::auth_gate::{authorize_provider_secret, require_authorized, resolve_caller_namespace},
    user_ops::ApiResult,
};
use contracts::{
    authz::Arn,
    auto_rag::{
        GetBucketAutoIndexReq, PutBucketAutoIndexReq, ReconcileBucketAutoIndexReq,
        validate_policy_id,
    },
    embedding::validate_provider_id,
    iam_actions::rag,
    unified_view::ProjectionId,
};
use model::Error;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::router) enum ProjectionAction {
    List,
    Create,
    Delete,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::router) enum AutoRagAction {
    List,
    Provider(&'static str),
    BucketGet,
    BucketPut,
    BucketReconcile,
    Upsert,
    DlqReplay,
    DlqGet,
    Delete,
    Get,
}

fn policy_seg(seg: Option<&str>) -> model::Result<&str> {
    let policy_id = seg.ok_or(Error::NotFound)?;
    validate_policy_id(policy_id)?;
    Ok(policy_id)
}

impl UserRouterState {
    pub(super) async fn handle_user_projections(
        &self,
        ctx: UserRouteCtx<'_>,
        action: ProjectionAction,
        seg: Option<&str>,
    ) -> ApiResult<serde_json::Value> {
        use ProjectionAction::*;
        match action {
            List => {
                let params = parse_query(ctx.query)?;
                let list = self
                    .user_ops
                    .user_list_projections(ctx.auth, query_param(&params, "source_kind"))
                    .await?;
                Ok(serde_json::json!({ "projections": list }))
            }
            Create => {
                let (req, explicit_rbac) =
                    parse_create_projection_payload(ctx.body_bytes, &ctx.auth.principal)?;
                Ok(to_val(
                    self.user_ops
                        .user_create_projection(ctx.auth, req, explicit_rbac)
                        .await?,
                )?)
            }
            Delete => {
                let projection_id = ProjectionId::parse(seg.ok_or(Error::NotFound)?)?;
                self.user_ops
                    .user_delete_projection(ctx.auth, &projection_id)
                    .await?;
                Ok(serde_json::json!({
                    "deleted": true,
                    "projection_id": projection_id,
                }))
            }
        }
    }

    pub(super) async fn handle_user_autorag(
        &self,
        ctx: UserRouteCtx<'_>,
        action: AutoRagAction,
        seg: Option<&str>,
    ) -> ApiResult<serde_json::Value> {
        use AutoRagAction::*;
        let auth = ctx.auth;
        let region = &self.function_region;
        match action {
            Provider(expected_op) => {
                use contracts::embedding::ProviderRequest::*;
                let request = parse_json(ctx.body_bytes)?;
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
                if expected_op != op {
                    return Err(Error::Unauthorized.into());
                }
                if action != rag::LIST {
                    validate_provider_id(id)?;
                }
                let account = resolve_caller_namespace(&self.authority, auth).await?;
                let arn = Arn::rag_provider(region, &account, id).to_gamja_arn();
                let denied = "embedding provider access denied";
                require_authorized(&self.authority, auth, action, &arn, denied).await?;
                if let CreateEmbeddingProvider(spec) = &request {
                    spec.validate(&account)?;
                    if let Some(reference) = spec.credentials() {
                        authorize_provider_secret(&self.authority, auth, &account, reference)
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
            BucketGet => {
                let req: GetBucketAutoIndexReq = parse_json(ctx.body_bytes)?;
                Ok(to_val(
                    self.user_ops
                        .user_get_bucket_auto_index(auth, region, &req.bucket)
                        .await?,
                )?)
            }
            BucketPut => {
                let req: PutBucketAutoIndexReq = parse_json(ctx.body_bytes)?;
                req.validate()?;
                if let Some(provider_id) = &req.provider_id {
                    validate_provider_id(provider_id)?;
                    let account = resolve_caller_namespace(&self.authority, auth).await?;
                    let arn = Arn::rag_provider(region, &account, provider_id).to_gamja_arn();
                    let denied = "embedding provider access denied";
                    require_authorized(&self.authority, auth, rag::GET, &arn, denied).await?;
                }
                Ok(to_val(
                    self.user_ops
                        .user_put_bucket_auto_index(auth, region, &req)
                        .await?,
                )?)
            }
            BucketReconcile => {
                let req: ReconcileBucketAutoIndexReq = parse_json(ctx.body_bytes)?;
                Ok(to_val(
                    self.user_ops
                        .user_reconcile_bucket_auto_index(auth, region, &req.bucket)
                        .await?,
                )?)
            }
            List => {
                let params = parse_query(ctx.query)?;
                let policies = self
                    .user_ops
                    .user_list_autorag(auth, query_param(&params, "bucket"))
                    .await?;
                Ok(serde_json::json!({ "policies": policies }))
            }
            DlqGet => {
                let policy_id = policy_seg(seg)?;
                let params = parse_query(ctx.query)?;
                let page = self
                    .user_ops
                    .user_list_autorag_dlq(
                        auth,
                        policy_id,
                        parse_dlq_limit(&params)?,
                        query_param(&params, "after"),
                    )
                    .await?;
                Ok(serde_json::json!({
                    "policy_id": policy_id,
                    "entries": page.entries,
                    "next_cursor": page.next_cursor,
                }))
            }
            Get => Ok(to_val(
                self.user_ops
                    .user_get_autorag_status(auth, policy_seg(seg)?)
                    .await?,
            )?),
            Upsert => {
                let req = parse_upsert_autorag_payload(ctx.body_bytes)?;
                Ok(to_val(self.user_ops.user_upsert_autorag(auth, req).await?)?)
            }
            Delete => {
                let policy_id = policy_seg(seg)?;
                self.user_ops.user_delete_autorag(auth, policy_id).await?;
                Ok(serde_json::json!({
                    "deleted": true,
                    "policy_id": policy_id,
                }))
            }
            DlqReplay => {
                let body: ReplayAutoRagDlqBody = parse_optional_json(ctx.body_bytes)?;
                Ok(to_val(
                    self.user_ops
                        .user_replay_autorag_dlq(auth, policy_seg(seg)?, body.entry_id.as_deref())
                        .await?,
                )?)
            }
        }
    }
}
