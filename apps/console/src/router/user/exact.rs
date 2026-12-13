#![forbid(unsafe_code)]
//! Exact-path User Space HTTP route handlers (objects, files, registry, STS, endpoints).

use super::{UserRouteCtx, routes::UserExactRoute};
use crate::{
    router::{
        UserRouterState,
        codec::{parse_json, parse_query, query_param, to_val},
    },
    user_ops::{
        ApiResult, CopyObjectRequest, CreateRepositoryRequest, PresignObjectRequest,
        RenameFileRequest, StsCredentialsRequest,
    },
};
use model::Error;

impl UserRouterState {
    pub(super) async fn dispatch_exact_user_route(
        &self,
        ctx: UserRouteCtx<'_>,
        route: UserExactRoute,
    ) -> ApiResult<serde_json::Value> {
        match route {
            UserExactRoute::ObjectsCopy => {
                let req: CopyObjectRequest = parse_json(ctx.body_bytes)?;
                self.user_ops.copy_object(ctx.auth, req).await
            }
            UserExactRoute::ObjectsPresign => {
                let req: PresignObjectRequest = parse_json(ctx.body_bytes)?;
                Ok(to_val(self.user_ops.presign_object(ctx.auth, req).await?)?)
            }
            UserExactRoute::ObjectsSummary => {
                let params = parse_query(ctx.query)?;
                let bucket = query_param(&params, "bucket").ok_or(Error::InvalidArgument(
                    "bucket query parameter required".into(),
                ))?;
                Ok(to_val(
                    self.user_ops.bucket_summary(ctx.auth, bucket).await?,
                )?)
            }
            UserExactRoute::FilesRename => {
                let req: RenameFileRequest = parse_json(ctx.body_bytes)?;
                self.user_ops.rename_file(ctx.auth, req).await
            }
            UserExactRoute::RegistryCreateRepo => {
                let req: CreateRepositoryRequest = parse_json(ctx.body_bytes)?;
                self.user_ops.create_repository(ctx.auth, req).await
            }
            UserExactRoute::StsCredentials => {
                let req: StsCredentialsRequest = parse_json(ctx.body_bytes)?;
                Ok(to_val(
                    self.user_ops.issue_sts_credentials(ctx.auth, req).await?,
                )?)
            }
            UserExactRoute::Endpoints => Ok(to_val(self.user_ops.endpoints())?),
            UserExactRoute::EventsStream => {
                Err(Error::InvalidArgument("events stream requires SSE dispatch".into()).into())
            }
        }
    }
}
