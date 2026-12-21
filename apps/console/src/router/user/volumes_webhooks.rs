#![forbid(unsafe_code)]
//! User Space Block Volume snapshots and Webhook/DLQ route handlers.

use super::UserRouteCtx;
use crate::{
    router::{
        UserRouterState,
        codec::{parse_json, to_val, validate_segment_id},
    },
    user_ops::ApiResult,
};
use model::Error;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::router) enum VolumeAction {
    List,
    SnapshotsList,
    SnapshotCreate,
    SnapshotRestore,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::router) enum WebhookAction {
    List,
    Upsert,
    Test,
    DlqList,
    DlqReplay,
    Delete,
}

fn segment_id(seg: Option<&str>) -> model::Result<&str> {
    let id = seg.ok_or(Error::NotFound)?;
    validate_segment_id(id)?;
    Ok(id)
}

impl UserRouterState {
    pub(super) async fn dispatch_user_volumes(
        &self,
        ctx: UserRouteCtx<'_>,
        action: VolumeAction,
        seg: Option<&str>,
    ) -> ApiResult<serde_json::Value> {
        use VolumeAction::*;
        match action {
            List => Ok(to_val(self.user_ops.list_volumes(ctx.auth).await?)?),
            SnapshotsList => Ok(serde_json::json!({
                "snapshots": self.user_ops.list_volume_snapshots(ctx.auth, segment_id(seg)?).await?
            })),
            SnapshotCreate => Ok(to_val(
                self.user_ops
                    .create_volume_snapshot(ctx.auth, segment_id(seg)?, parse_json(ctx.body_bytes)?)
                    .await?,
            )?),
            SnapshotRestore => {
                let (vol_id, snap_id) = seg
                    .and_then(|s| s.split_once("/snapshots/"))
                    .ok_or(Error::NotFound)?;
                validate_segment_id(vol_id)?;
                validate_segment_id(snap_id)?;
                self.user_ops
                    .restore_volume_snapshot(ctx.auth, vol_id, snap_id)
                    .await
            }
        }
    }

    pub(super) async fn dispatch_user_webhooks(
        &self,
        ctx: UserRouteCtx<'_>,
        action: WebhookAction,
        seg: Option<&str>,
    ) -> ApiResult<serde_json::Value> {
        use WebhookAction::*;
        match action {
            List => Ok(serde_json::json!({
                "hooks": self.user_ops.list_webhooks(ctx.auth).await?
            })),
            Upsert => Ok(to_val(
                self.user_ops
                    .upsert_webhook(ctx.auth, parse_json(ctx.body_bytes)?)
                    .await?,
            )?),
            Test => {
                self.user_ops
                    .test_webhook(ctx.auth, parse_json(ctx.body_bytes)?)
                    .await
            }
            DlqList => {
                let query = crate::router::codec::dlq_query(ctx.query)?;
                Ok(to_val(
                    self.user_ops.list_webhook_dlq(ctx.auth, query).await?,
                )?)
            }
            DlqReplay => {
                let id = seg.ok_or(Error::NotFound)?;
                contracts::events::validate_hook_dlq_entry_id(id)?;
                self.user_ops.replay_webhook_dlq(ctx.auth, id).await
            }
            Delete => {
                self.user_ops
                    .delete_webhook(ctx.auth, segment_id(seg)?)
                    .await
            }
        }
    }
}
