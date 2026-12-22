#![forbid(unsafe_code)]
//! User Space HTTP route handlers for `/console/api/user/rdb/*`.

use super::UserRouteCtx;
use crate::{router::UserRouterState, user_ops::ApiResult};

impl UserRouterState {
    pub(super) async fn dispatch_user_rdb(
        &self,
        ctx: UserRouteCtx<'_>,
        seg: Option<&str>,
    ) -> ApiResult<serde_json::Value> {
        self.user_ops
            .rdb_request(ctx.auth, seg, ctx.body_bytes)
            .await
    }
}
