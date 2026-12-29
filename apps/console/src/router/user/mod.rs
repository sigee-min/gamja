#![forbid(unsafe_code)]
//! IAM-scoped User Space Wave 2.5 HTTP router (`/console/api/user/*`).

pub(super) mod catalogs;
mod events_stream;
pub(super) mod functions;
mod hybrid;
pub(super) mod tables;
pub(super) mod volumes_webhooks;

use super::{
    UserRouterState,
    codec::{
        RouterBoxBody as BoxBody, json_response, parse_as_of_header, parse_branch_header,
        parse_json, parse_query, query_param, read_json_body, to_val,
    },
    enforce_resolved_requirement,
    requirements::resolve_policy,
    requirements_user::{UserAction, match_user_route},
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
        use UserAction::*;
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
        if matches!(route.action, Delegated) {
            return Err(Error::NotFound.into());
        }
        let hybrid = matches!(route.action, Table(tables::TableAction::HybridSearch));
        if hybrid
            && auth.signing_access_key.is_some()
            && req.headers().get_all("cookie").iter().any(|h| {
                h.to_str().map_or(true, |v| {
                    v.split(';').any(|pair| {
                        pair.trim()
                            .split_once('=')
                            .is_some_and(|(k, _)| k == contracts::headers::CONSOLE_SESSION_COOKIE)
                    })
                })
            })
        {
            return Err(Error::Unauthorized.into());
        }
        let resolved = resolve_policy(route.policy, route.path, &path, &query);
        enforce_resolved_requirement(&self.authority, &auth, resolved)
            .await
            .map_err(|err| {
                if hybrid {
                    hybrid::denial(err, contracts::iam_actions::gamjavector::HYBRID_SEARCH)
                } else {
                    err
                }
            })?;
        if method == Method::HEAD {
            return Err(Error::NotFound.into());
        }

        let branch_hdr = parse_branch_header(req.headers())?;
        let as_of_hdr = parse_as_of_header(req.headers())?;
        let last_event_id = events_stream::parse_last_event_id(req.headers())?;
        let explicit_branch = branch_hdr
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let normalized_branch = explicit_branch.filter(|s| *s != contracts::branch::MAIN_BRANCH);
        if !matches!(route.action, StackBranch(_))
            && let Some(b) = normalized_branch
        {
            self.user_ops
                .validate_user_branch_selector(&auth, Some(b))
                .await?;
        }

        if matches!(route.action, EventsStream) {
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
            branch_hdr: if matches!(route.action, Table(op) if op.allows_branch()) {
                explicit_branch
            } else {
                normalized_branch
            },
            as_of_hdr,
        };
        if !matches!(route.action, Table(_)) {
            ctx.reject_unsupported_branch()?;
        }
        if let StackBranch(decode) = route.action {
            return self
                .user_ops
                .console_branch(ctx.auth, decode(ctx.query, ctx.body_bytes)?)
                .await;
        }

        let (auth, body) = (ctx.auth, ctx.body_bytes);
        let value = match route.action {
            ObjectsCopy => {
                self.user_ops
                    .copy_object(auth, parse_json::<CopyObjectRequest>(body)?)
                    .await
            }
            ObjectsPresign => Ok(to_val(
                self.user_ops
                    .presign_object(auth, parse_json::<PresignObjectRequest>(body)?)
                    .await?,
            )?),
            ObjectsSummary => {
                let params = parse_query(ctx.query)?;
                let bucket = query_param(&params, "bucket").ok_or(Error::InvalidArgument(
                    "bucket query parameter required".into(),
                ))?;
                Ok(to_val(self.user_ops.bucket_summary(auth, bucket).await?)?)
            }
            FilesRename => {
                self.user_ops
                    .rename_file(auth, parse_json::<RenameFileRequest>(body)?)
                    .await
            }
            RegistryCreateRepo => {
                self.user_ops
                    .create_repository(auth, parse_json::<CreateRepositoryRequest>(body)?)
                    .await
            }
            StsCredentials => Ok(to_val(
                self.user_ops
                    .issue_sts_credentials(auth, parse_json::<StsCredentialsRequest>(body)?)
                    .await?,
            )?),
            Endpoints => Ok(to_val(self.user_ops.endpoints())?),
            Table(op) => self.dispatch_user_tables(ctx, op, seg).await,
            Volume(op) => self.dispatch_user_volumes(ctx, op, seg).await,
            Webhook(op) => self.dispatch_user_webhooks(ctx, op, seg).await,
            Projection(op) => self.handle_user_projections(ctx, op, seg).await,
            AutoRag(op) => self.handle_user_autorag(ctx, op, seg).await,
            Function(op) => self.dispatch_user_functions(ctx, op).await,
            Kv(op) => self.user_ops.kv_request(auth, Some(op), body).await,
            RdbConfig => Ok(to_val(self.user_ops.rdb_config())?),
            RdbOp => self.user_ops.rdb_request(auth, seg, body).await,
            NotFound | Delegated | EventsStream | StackBranch(_) => Err(Error::NotFound.into()),
        }?;
        Ok(json_response(&value)?)
    }
}
