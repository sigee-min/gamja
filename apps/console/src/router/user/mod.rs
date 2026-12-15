#![forbid(unsafe_code)]
//! IAM-scoped User Space Wave 2.5 HTTP router (`/console/api/user/*`).

mod catalogs;
mod events_stream;
mod exact;
mod functions;
mod rdb;
mod routes;
mod stack_branches;
mod tables;
mod volumes_webhooks;

use super::{
    UserRouterState,
    codec::{
        RouterBoxBody as BoxBody, json_response, parse_as_of_header, parse_branch_header,
        read_json_body,
    },
};
pub use crate::shared::auth_gate::{
    ConsoleHttpAuth as UserHttpAuth, authorize_http_caller as authorize_user_http,
};
use crate::{
    shared::error_mapper::ConsoleErrorMapper,
    user_ops::{ApiResult, UserApiError},
};
use bytes::Bytes;
use http::{Method, Request, Response};
use hyper::body::Incoming;
use model::{Error, Result};
use routes::{EXACT_ROUTES, UserDomain, match_domain_route, match_exact_route};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum UserRouteMethod {
    Get,
    Post,
    Other,
}

impl UserRouteMethod {
    pub(super) fn from_http(method: &Method) -> Self {
        match *method {
            Method::GET => Self::Get,
            Method::POST => Self::Post,
            _ => Self::Other,
        }
    }

    pub(super) fn is_get(self) -> bool {
        self == Self::Get
    }

    pub(super) fn is_post(self) -> bool {
        self == Self::Post
    }
}

#[derive(Clone, Copy)]
pub(super) struct UserRouteCtx<'a> {
    pub(super) auth: &'a UserHttpAuth,
    pub(super) method: UserRouteMethod,
    pub(super) path: &'a str,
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
            if !self.method.is_get() {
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

pub(super) fn is_user_space_route(path: &str) -> bool {
    EXACT_ROUTES.iter().any(|spec| spec.path == path) || match_domain_route(path).is_some()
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

        let method = UserRouteMethod::from_http(req.method());
        if !matches!(*req.method(), Method::GET | Method::HEAD)
            && let Err(err) = self.authority.check_write_allowed(&auth.principal, None)
        {
            return Err(UserApiError::Core(err));
        }

        let path = req.uri().path().to_owned();
        let query = req.uri().query().unwrap_or("").to_owned();
        crate::router::enforce_route_requirement(
            &self.authority,
            &auth,
            req.method(),
            &path,
            &query,
        )
        .await?;
        let branch_hdr = parse_branch_header(req.headers())?;
        let as_of_hdr = parse_as_of_header(req.headers())?;
        let last_event_id = events_stream::parse_last_event_id(req.headers())?;
        let normalized_branch = branch_hdr
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != contracts::branch::MAIN_BRANCH);
        if !matches!(
            match_domain_route(&path),
            Some((UserDomain::StackBranches, _))
        ) && let Some(b) = normalized_branch
        {
            self.user_ops
                .validate_user_branch_selector(&auth, Some(b))
                .await?;
        }

        if method.is_get() && path == events_stream::USER_EVENTS_STREAM_PATH {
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

        let body_bytes = if method.is_post() {
            read_json_body(req).await?
        } else {
            Bytes::new()
        };

        let ctx = UserRouteCtx {
            auth: &auth,
            method,
            path: &path,
            query: &query,
            body_bytes: &body_bytes,
            branch_hdr: normalized_branch,
            as_of_hdr,
        };
        self.dispatch_user_wave25(ctx).await
    }

    async fn dispatch_user_wave25(&self, ctx: UserRouteCtx<'_>) -> ApiResult<Response<BoxBody>> {
        if let Some(exact) = match_exact_route(ctx.method, ctx.path) {
            ctx.reject_unsupported_branch()?;
            return Ok(json_response(
                &self.dispatch_exact_user_route(ctx, exact).await?,
            )?);
        }
        let Some((domain, sub_path)) = match_domain_route(ctx.path) else {
            return Err(Error::NotFound.into());
        };
        let value = match domain {
            UserDomain::Tables => self.dispatch_user_tables(ctx, sub_path).await,
            UserDomain::Volumes => {
                ctx.reject_unsupported_branch()?;
                self.dispatch_user_volumes(ctx, sub_path).await
            }
            UserDomain::Webhooks => {
                ctx.reject_unsupported_branch()?;
                self.dispatch_user_webhooks(ctx, sub_path).await
            }
            UserDomain::Branches => {
                ctx.reject_unsupported_branch()?;
                self.handle_user_branches(
                    ctx.auth,
                    ctx.method.is_get(),
                    ctx.method.is_post(),
                    ctx.path,
                    ctx.query,
                    ctx.body_bytes,
                )
                .await
            }
            UserDomain::StackBranches => {
                ctx.reject_unsupported_branch()?;
                return self.handle_user_stack_branches(ctx).await;
            }
            UserDomain::Projections => {
                ctx.reject_unsupported_branch()?;
                self.handle_user_projections(
                    ctx.auth,
                    ctx.method.is_get(),
                    ctx.method.is_post(),
                    ctx.path,
                    ctx.query,
                    ctx.body_bytes,
                )
                .await
            }
            UserDomain::AutoRag => {
                ctx.reject_unsupported_branch()?;
                self.handle_user_autorag(
                    ctx.auth,
                    ctx.method.is_get(),
                    ctx.method.is_post(),
                    ctx.path,
                    ctx.query,
                    ctx.body_bytes,
                )
                .await
            }
            UserDomain::Functions => {
                ctx.reject_unsupported_branch()?;
                self.dispatch_user_functions(ctx, sub_path).await
            }
            UserDomain::Kv => {
                ctx.reject_unsupported_branch()?;
                if !ctx.method.is_post() {
                    return Err(Error::NotFound.into());
                }
                self.user_ops
                    .kv_request(ctx.auth, sub_path, ctx.body_bytes)
                    .await
            }
            UserDomain::Rdb => {
                ctx.reject_unsupported_branch()?;
                self.dispatch_user_rdb(ctx, sub_path).await
            }
        }?;
        Ok(json_response(&value)?)
    }
}

#[cfg(test)]
mod tests {
    use super::routes::{
        TABLE_POST_SUBROUTES, TablePostSubroute, UserExactRoute, extract_segment_between,
        match_suffix_route,
    };
    use super::*;

    #[test]
    fn wave25_route_classifier_matches_exact_and_domain_paths() {
        for path in [
            "/console/api/user/objects/copy",
            "/console/api/user/objects/presign",
            "/console/api/user/objects/summary",
            "/console/api/user/files/rename",
            "/console/api/user/registry/repositories",
            "/console/api/user/sts/credentials",
            "/console/api/user/endpoints",
            "/console/api/user/events/stream",
            "/console/api/user/tables",
            "/console/api/user/tables/orders/items/query",
            "/console/api/user/volumes",
            "/console/api/user/volumes/vol-1/snapshots",
            "/console/api/user/webhooks",
            "/console/api/user/webhooks/dlq",
            "/console/api/user/branches",
            "/console/api/user/branches/diff",
            "/console/api/user/projections",
            "/console/api/user/projections/p1/delete",
            "/console/api/user/autorag",
            "/console/api/user/autorag/pol-1/dlq",
        ] {
            assert!(is_user_space_route(path), "expected match for {path}");
        }

        for path in [
            "/console/api/user/unknown",
            "/console/api/user/tables_extra",
            "/console/api/admin/branches",
            "/console/api/user/objects/copy/extra",
        ] {
            assert!(!is_user_space_route(path), "unexpected match for {path}");
        }
    }

    #[test]
    fn exact_and_table_subroute_tables_preserve_precedence() {
        assert_eq!(
            match_exact_route(UserRouteMethod::Post, "/console/api/user/objects/copy"),
            Some(UserExactRoute::ObjectsCopy)
        );
        assert_eq!(
            match_exact_route(UserRouteMethod::Get, "/console/api/user/objects/copy"),
            None
        );
        assert_eq!(
            match_suffix_route("orders/items/delete", TABLE_POST_SUBROUTES),
            Some(("orders", TablePostSubroute::ItemsDelete))
        );
        assert_eq!(
            match_suffix_route("orders/delete", TABLE_POST_SUBROUTES),
            Some(("orders", TablePostSubroute::Delete))
        );
        assert_eq!(
            extract_segment_between(
                "/console/api/user/webhooks/dlq/entry-1/replay",
                "/console/api/user/webhooks/dlq/",
                "/replay",
            ),
            Some("entry-1")
        );
        assert_eq!(
            extract_segment_between(
                "/console/api/user/webhooks/dlq/replay",
                "/console/api/user/webhooks/dlq/",
                "/replay",
            ),
            Some("")
        );
    }
}
