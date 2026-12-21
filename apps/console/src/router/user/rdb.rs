#![forbid(unsafe_code)]
//! User Space HTTP route handlers for `/console/api/user/rdb/*`.

use super::UserRouteCtx;
use crate::{
    router::{
        UserRouterState,
        codec::{parse_json, to_val},
    },
    user_ops::ApiResult,
};
use model::Error;
use serde_json::json;

impl UserRouterState {
    pub(super) async fn dispatch_user_rdb(
        &self,
        ctx: UserRouteCtx<'_>,
        seg: Option<&str>,
    ) -> ApiResult<serde_json::Value> {
        let (auth, body) = (ctx.auth, ctx.body_bytes);
        match seg.ok_or(Error::NotFound)? {
            "containers" => Ok(json!({
                "containers": self.user_ops.rdb_list_containers(auth, parse_json(body)?).await?
            })),
            "collections" => Ok(json!({
                "collections": self.user_ops.rdb_list_collections(auth, parse_json(body)?).await?
            })),
            "describe" => Ok(to_val(
                self.user_ops.rdb_describe(auth, parse_json(body)?).await?,
            )?),
            "page" => Ok(to_val(
                self.user_ops.rdb_page(auth, parse_json(body)?).await?,
            )?),
            "item" => Ok(json!({
                "item": self.user_ops.rdb_get_item(auth, parse_json(body)?).await?
            })),
            "query" => Ok(to_val(
                self.user_ops.rdb_query(auth, parse_json(body)?).await?,
            )?),
            _ => Err(Error::NotFound.into()),
        }
    }
}
