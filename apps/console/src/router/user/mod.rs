#![forbid(unsafe_code)]
//! IAM-scoped User Space Wave 2.5 HTTP router (`/console/api/user/*`).

mod catalogs;
mod events_stream;
mod functions;
mod rdb;
mod stack_branches;
mod tables;
mod volumes_webhooks;

use super::{
    UserRouterState,
    codec::{
        RouterBoxBody as BoxBody, json_response, parse_as_of_header, parse_branch_header,
        parse_json, parse_query, query_param, read_json_body, to_val,
    },
    enforce_resolved_requirement,
    requirements::resolve_policy,
    requirements_user::{UserHandler, match_user_route},
};
pub use crate::shared::auth_gate::{
    ConsoleHttpAuth as UserHttpAuth, authorize_http_caller as authorize_user_http,
};
use crate::{
    shared::error_mapper::ConsoleErrorMapper,
    user_ops::{
        ApiResult, CopyObjectRequest, CreateRepositoryRequest, PresignObjectRequest,
        RenameFileRequest, StsCredentialsRequest, UserApiError,
    },
};
use bytes::Bytes;
use http::{Method, Request, Response};
use hyper::body::Incoming;
use model::{Error, Result};

#[derive(Clone, Copy)]
pub(super) struct UserRouteCtx<'a> {
    pub(super) auth: &'a UserHttpAuth,
    pub(super) is_get: bool,
    pub(super) query: &'a str,
    pub(super) body_bytes: &'a [u8],
    pub(super) branch_hdr: Option<&'a str>,
    pub(super) as_of_hdr: Option<u64>,
}

impl UserRouteCtx<'_> {
    pub(super) fn reject_as_of_mutation(&self) -> Result<()> {
        if self.as_of_hdr.is_some() {
            return Err(Error::InvalidArgument(
                "cannot mutate historical x-gamja-as-of view".into(),
            ));
        }
        Ok(())
    }

    pub(super) fn reject_unsupported_branch(&self) -> Result<()> {
        if self.as_of_hdr.is_some() {
            if !self.is_get {
                return Err(Error::InvalidArgument(
                    "cannot mutate historical x-gamja-as-of view".into(),
                ));
            }
            return Err(Error::InvalidArgument(
                "x-gamja-as-of is not supported on this endpoint".into(),
            ));
        }
        if self.branch_hdr.is_some() {
            return Err(Error::InvalidArgument(
                "x-gamja-branch is not supported on this endpoint".into(),
            ));
        }
        Ok(())
    }
}

pub(super) fn map_user_error_response(err: &UserApiError) -> Response<BoxBody> {
    ConsoleErrorMapper::user_to_response(err)
}

impl UserRouterState {
    pub(super) async fn handle_user_space_route(
        &self,
        req: Request<Incoming>,
    ) -> ApiResult<Response<BoxBody>> {
        let auth = authorize_user_http(
            &self.authority,
            &self.cfg.security_sync,
            req.method(),
            req.headers(),
            &self.cfg.public_origin,
        )
        .await?;

        let method = req.method().clone();
        if !matches!(method, Method::GET | Method::HEAD)
            && let Err(err) = self.authority.check_write_allowed(&auth.principal, None)
        {
            return Err(UserApiError::Core(err));
        }

        let path = req.uri().path().to_owned();
        let query = req.uri().query().unwrap_or("").to_owned();
        let Some((route, seg)) = match_user_route(&method, &path) else {
            return Err(Error::NotFound.into());
        };
        if route.handler == UserHandler::Delegated {
            return Err(Error::NotFound.into());
        }
        let resolved = resolve_policy(route.policy, route.path, &path, &query);
        enforce_resolved_requirement(&self.authority, &auth, resolved).await?;
        if method == Method::HEAD {
            return Err(Error::NotFound.into());
        }

        let branch_hdr = parse_branch_header(req.headers())?;
        let as_of_hdr = parse_as_of_header(req.headers())?;
        let last_event_id = events_stream::parse_last_event_id(req.headers())?;
        let normalized_branch = branch_hdr
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != contracts::branch::MAIN_BRANCH);
        if !matches!(route.handler, UserHandler::StackBranch(_))
            && let Some(b) = normalized_branch
        {
            self.user_ops
                .validate_user_branch_selector(&auth, Some(b))
                .await?;
        }

        if route.handler == UserHandler::EventsStream {
            return self
                .handle_user_events_stream(
                    &auth,
                    &query,
                    last_event_id.as_deref(),
                    normalized_branch,
                    as_of_hdr,
                )
                .await;
        }

        let body_bytes = if method == Method::POST {
            read_json_body(req).await?
        } else {
            Bytes::new()
        };

        let ctx = UserRouteCtx {
            auth: &auth,
            is_get: method == Method::GET,
            query: &query,
            body_bytes: &body_bytes,
            branch_hdr: normalized_branch,
            as_of_hdr,
        };
        self.dispatch_user_handler(ctx, route.handler, seg).await
    }

    async fn dispatch_user_handler(
        &self,
        ctx: UserRouteCtx<'_>,
        handler: UserHandler,
        seg: Option<&str>,
    ) -> ApiResult<Response<BoxBody>> {
        use UserHandler::*;
        if !matches!(
            handler,
            TablesList
                | TablesCreate
                | TableItemsQuery
                | TableItemsPut
                | TableItemsUpdate
                | TableItemsDelete
                | TableDelete
                | TableHybridSearch
                | TableMultiVecSearch
        ) {
            ctx.reject_unsupported_branch()?;
        }

        if let StackBranch(op) = handler {
            return self.handle_user_stack_branches(ctx, op).await;
        }

        let value = match handler {
            ObjectsCopy => {
                let req: CopyObjectRequest = parse_json(ctx.body_bytes)?;
                self.user_ops.copy_object(ctx.auth, req).await
            }
            ObjectsPresign => {
                let req: PresignObjectRequest = parse_json(ctx.body_bytes)?;
                Ok(to_val(self.user_ops.presign_object(ctx.auth, req).await?)?)
            }
            ObjectsSummary => {
                let params = parse_query(ctx.query)?;
                let bucket = query_param(&params, "bucket").ok_or(Error::InvalidArgument(
                    "bucket query parameter required".into(),
                ))?;
                Ok(to_val(
                    self.user_ops.bucket_summary(ctx.auth, bucket).await?,
                )?)
            }
            FilesRename => {
                let req: RenameFileRequest = parse_json(ctx.body_bytes)?;
                self.user_ops.rename_file(ctx.auth, req).await
            }
            RegistryCreateRepo => {
                let req: CreateRepositoryRequest = parse_json(ctx.body_bytes)?;
                self.user_ops.create_repository(ctx.auth, req).await
            }
            StsCredentials => {
                let req: StsCredentialsRequest = parse_json(ctx.body_bytes)?;
                Ok(to_val(
                    self.user_ops.issue_sts_credentials(ctx.auth, req).await?,
                )?)
            }
            Endpoints => Ok(to_val(self.user_ops.endpoints())?),
            TablesList | TablesCreate | TableItemsQuery | TableItemsPut | TableItemsUpdate
            | TableItemsDelete | TableDelete | TableHybridSearch | TableMultiVecSearch => {
                self.dispatch_user_tables(ctx, handler, seg).await
            }
            VolumesList | VolumeSnapshotsList | VolumeSnapshotCreate | VolumeSnapshotRestore => {
                self.dispatch_user_volumes(ctx, handler, seg).await
            }
            WebhooksList | WebhooksUpsert | WebhooksTest | WebhooksDlqList | WebhooksDlqReplay
            | WebhooksDelete => self.dispatch_user_webhooks(ctx, handler, seg).await,
            ProjectionsList | ProjectionsCreate | ProjectionsDelete => {
                self.handle_user_projections(ctx, handler, seg).await
            }
            AutoRagList | AutoRagProvider(_) | AutoRagBucket(_) | AutoRagUpsert
            | AutoRagDlqReplay | AutoRagDlqGet | AutoRagDelete | AutoRagGet => {
                self.handle_user_autorag(ctx, handler, seg).await
            }
            Functions(op) => self.dispatch_user_functions(ctx, op).await,
            Kv(op) => {
                self.user_ops
                    .kv_request(ctx.auth, Some(op), ctx.body_bytes)
                    .await
            }
            RdbConfig | RdbOp => self.dispatch_user_rdb(ctx, handler, seg).await,
            RdbRoot | Delegated | EventsStream | StackBranch(_) => Err(Error::NotFound.into()),
        }?;
        Ok(json_response(&value)?)
    }
}
