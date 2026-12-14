#![forbid(unsafe_code)]
//! User Space Block Volume snapshots and Webhook/DLQ route handlers.

use super::{UserHttpAuth, UserRouteCtx, UserRouteMethod, routes::extract_segment_between};
use crate::{
    router::{
        UserRouterState,
        codec::{parse_json, to_val, validate_segment_id},
    },
    shared::hooks_client::HookTestRequest,
    user_ops::ApiResult,
    user_volumes_hooks::CreateVolumeSnapshotRequest,
};
use contracts::events::HookUpsertRequest;
use model::Error;

impl UserRouterState {
    pub(super) async fn dispatch_user_volumes(
        &self,
        ctx: UserRouteCtx<'_>,
        sub_path: Option<&str>,
    ) -> ApiResult<serde_json::Value> {
        match (ctx.method, sub_path) {
            (UserRouteMethod::Get, None) => {
                Ok(to_val(self.user_ops.list_volumes(ctx.auth).await?)?)
            }
            (UserRouteMethod::Get, Some(rest)) => {
                let vol_id = rest.strip_suffix("/snapshots").ok_or(Error::NotFound)?;
                validate_segment_id(vol_id)?;
                let snapshots = self
                    .user_ops
                    .list_volume_snapshots(ctx.auth, vol_id)
                    .await?;
                Ok(serde_json::json!({ "snapshots": snapshots }))
            }
            (UserRouteMethod::Post, Some(rest)) => {
                self.dispatch_user_volume_post(ctx.auth, rest, ctx.body_bytes)
                    .await
            }
            _ => Err(Error::NotFound.into()),
        }
    }

    async fn dispatch_user_volume_post(
        &self,
        auth: &UserHttpAuth,
        rest: &str,
        body_bytes: &[u8],
    ) -> ApiResult<serde_json::Value> {
        if let Some(vol_id) = rest.strip_suffix("/snapshots") {
            validate_segment_id(vol_id)?;
            let req: CreateVolumeSnapshotRequest = parse_json(body_bytes)?;
            return Ok(to_val(
                self.user_ops
                    .create_volume_snapshot(auth, vol_id, req)
                    .await?,
            )?);
        }
        if let Some(prefix) = rest.strip_suffix("/restore")
            && let Some((vol_id, snap_id)) = prefix.split_once("/snapshots/")
        {
            validate_segment_id(vol_id)?;
            validate_segment_id(snap_id)?;
            return self
                .user_ops
                .restore_volume_snapshot(auth, vol_id, snap_id)
                .await;
        }
        Err(Error::NotFound.into())
    }

    pub(super) async fn dispatch_user_webhooks(
        &self,
        ctx: UserRouteCtx<'_>,
        sub_path: Option<&str>,
    ) -> ApiResult<serde_json::Value> {
        match (ctx.method, sub_path) {
            (UserRouteMethod::Get, None) => {
                let hooks = self.user_ops.list_webhooks(ctx.auth).await?;
                Ok(serde_json::json!({ "hooks": hooks }))
            }
            (UserRouteMethod::Post, None) => {
                let req: HookUpsertRequest = parse_json(ctx.body_bytes)?;
                Ok(to_val(self.user_ops.upsert_webhook(ctx.auth, req).await?)?)
            }
            (UserRouteMethod::Post, Some("test")) => {
                let req: HookTestRequest = parse_json(ctx.body_bytes)?;
                self.user_ops.test_webhook(ctx.auth, req).await
            }
            (UserRouteMethod::Get, Some("dlq")) => {
                let query = crate::router::codec::dlq_query(ctx.query)?;
                Ok(to_val(
                    self.user_ops.list_webhook_dlq(ctx.auth, query).await?,
                )?)
            }
            (UserRouteMethod::Post, Some(_)) => self.dispatch_user_webhook_item_post(ctx).await,
            _ => Err(Error::NotFound.into()),
        }
    }

    async fn dispatch_user_webhook_item_post(
        &self,
        ctx: UserRouteCtx<'_>,
    ) -> ApiResult<serde_json::Value> {
        if let Some(id) =
            extract_segment_between(ctx.path, "/console/api/user/webhooks/dlq/", "/replay")
        {
            contracts::events::validate_hook_dlq_entry_id(id)?;
            return self.user_ops.replay_webhook_dlq(ctx.auth, id).await;
        }
        if let Some(id) =
            extract_segment_between(ctx.path, "/console/api/user/webhooks/", "/delete")
        {
            validate_segment_id(id)?;
            return self.user_ops.delete_webhook(ctx.auth, id).await;
        }
        Err(Error::NotFound.into())
    }
}
