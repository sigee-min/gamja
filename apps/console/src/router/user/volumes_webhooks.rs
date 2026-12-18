#![forbid(unsafe_code)]
//! User Space Block Volume snapshots and Webhook/DLQ route handlers.

use super::UserRouteCtx;
use crate::{
    router::{
        UserRouterState,
        codec::{parse_json, to_val, validate_segment_id},
        requirements_user::UserHandler,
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
        handler: UserHandler,
        seg: Option<&str>,
    ) -> ApiResult<serde_json::Value> {
        use UserHandler::*;
        match handler {
            VolumesList => Ok(to_val(self.user_ops.list_volumes(ctx.auth).await?)?),
            VolumeSnapshotsList => {
                let vol_id = seg.ok_or(Error::NotFound)?;
                validate_segment_id(vol_id)?;
                let snapshots = self
                    .user_ops
                    .list_volume_snapshots(ctx.auth, vol_id)
                    .await?;
                Ok(serde_json::json!({ "snapshots": snapshots }))
            }
            VolumeSnapshotCreate => {
                let vol_id = seg.ok_or(Error::NotFound)?;
                validate_segment_id(vol_id)?;
                let req: CreateVolumeSnapshotRequest = parse_json(ctx.body_bytes)?;
                Ok(to_val(
                    self.user_ops
                        .create_volume_snapshot(ctx.auth, vol_id, req)
                        .await?,
                )?)
            }
            VolumeSnapshotRestore => {
                let (vol_id, snap_id) = seg
                    .and_then(|s| s.split_once("/snapshots/"))
                    .ok_or(Error::NotFound)?;
                validate_segment_id(vol_id)?;
                validate_segment_id(snap_id)?;
                self.user_ops
                    .restore_volume_snapshot(ctx.auth, vol_id, snap_id)
                    .await
            }
            _ => Err(Error::NotFound.into()),
        }
    }

    pub(super) async fn dispatch_user_webhooks(
        &self,
        ctx: UserRouteCtx<'_>,
        handler: UserHandler,
        seg: Option<&str>,
    ) -> ApiResult<serde_json::Value> {
        use UserHandler::*;
        match handler {
            WebhooksList => {
                let hooks = self.user_ops.list_webhooks(ctx.auth).await?;
                Ok(serde_json::json!({ "hooks": hooks }))
            }
            WebhooksUpsert => {
                let req: HookUpsertRequest = parse_json(ctx.body_bytes)?;
                Ok(to_val(self.user_ops.upsert_webhook(ctx.auth, req).await?)?)
            }
            WebhooksTest => {
                let req: HookTestRequest = parse_json(ctx.body_bytes)?;
                self.user_ops.test_webhook(ctx.auth, req).await
            }
            WebhooksDlqList => {
                let query = crate::router::codec::dlq_query(ctx.query)?;
                Ok(to_val(
                    self.user_ops.list_webhook_dlq(ctx.auth, query).await?,
                )?)
            }
            WebhooksDlqReplay => {
                let id = seg.ok_or(Error::NotFound)?;
                contracts::events::validate_hook_dlq_entry_id(id)?;
                self.user_ops.replay_webhook_dlq(ctx.auth, id).await
            }
            WebhooksDelete => {
                let id = seg.ok_or(Error::NotFound)?;
                validate_segment_id(id)?;
                self.user_ops.delete_webhook(ctx.auth, id).await
            }
            _ => Err(Error::NotFound.into()),
        }
    }
}
