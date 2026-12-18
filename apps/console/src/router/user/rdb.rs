#![forbid(unsafe_code)]
//! User Space HTTP route handlers for `/console/api/user/rdb/*`.

use super::UserRouteCtx;
use crate::{
    router::{
        UserRouterState,
        codec::{parse_json, to_val},
        requirements_user::UserHandler,
    },
    user::rdb::{
        RdbCollectionsRequest, RdbDescribeRequest, RdbGetItemRequest, RdbPageRequest,
        RdbQueryRequest, RdbTargetRequest,
    },
    user_ops::ApiResult,
};
use model::Error;
use serde_json::json;

impl UserRouterState {
    pub(super) async fn dispatch_user_rdb(
        &self,
        ctx: UserRouteCtx<'_>,
        handler: UserHandler,
        seg: Option<&str>,
    ) -> ApiResult<serde_json::Value> {
        if handler == UserHandler::RdbConfig {
            return Ok(to_val(self.user_ops.rdb_config())?);
        }
        match seg.ok_or(Error::NotFound)? {
            "containers" => {
                let req: RdbTargetRequest = parse_json(ctx.body_bytes)?;
                let containers = self.user_ops.rdb_list_containers(ctx.auth, req).await?;
                Ok(json!({ "containers": containers }))
            }
            "collections" => {
                let req: RdbCollectionsRequest = parse_json(ctx.body_bytes)?;
                let collections = self.user_ops.rdb_list_collections(ctx.auth, req).await?;
                Ok(json!({ "collections": collections }))
            }
            "describe" => {
                let req: RdbDescribeRequest = parse_json(ctx.body_bytes)?;
                let schema = self.user_ops.rdb_describe(ctx.auth, req).await?;
                Ok(to_val(schema)?)
            }
            "page" => {
                let req: RdbPageRequest = parse_json(ctx.body_bytes)?;
                let page = self.user_ops.rdb_page(ctx.auth, req).await?;
                Ok(to_val(page)?)
            }
            "item" => {
                let req: RdbGetItemRequest = parse_json(ctx.body_bytes)?;
                let item = self.user_ops.rdb_get_item(ctx.auth, req).await?;
                Ok(json!({ "item": item }))
            }
            "query" => {
                let req: RdbQueryRequest = parse_json(ctx.body_bytes)?;
                let res = self.user_ops.rdb_query(ctx.auth, req).await?;
                Ok(to_val(res)?)
            }
            _ => Err(Error::NotFound.into()),
        }
    }
}
