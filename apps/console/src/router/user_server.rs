#![forbid(unsafe_code)]
//! `gamja-console-user` HTTP surface: User Portal shell/assets, `/console/api/user/*`, and the
//! session/self-service `/auth/*` routes. Every Admin Console API and admin-only `/auth/*`
//! identity route fails closed with `404` before any delegation to `Authority`.

mod denials;

use super::{
    ConsoleHttpServer, RouterConfig, SurfaceRouter, gate_delegated_request, into_http_reply,
    not_found_reply, reject_untrusted_transport, serve_surface,
    user::{self, map_user_error_response},
};
use crate::{console_http::ConsoleHttpHandler, user_ops::UserOpsService};
use auth::{
    Authority,
    http::{HttpReply, front_door::FrontDoorTransport},
};
use gateway_kit::http::ClusterTlsSlot;
use http::Request;
use hyper::body::Incoming;
use model::{Error, Result};
use std::{
    net::SocketAddr,
    sync::{Arc, atomic::AtomicUsize},
    time::Duration,
};
use tokio::{net::TcpListener, sync::watch};

pub struct UserRouterParams {
    pub bind: SocketAddr,
    pub authority: Arc<Authority>,
    pub console_http: Arc<ConsoleHttpHandler>,
    pub user_ops: Arc<UserOpsService>,
    pub cfg: RouterConfig,
    pub function_region: String,
    pub drain_timeout: Duration,
    /// Hot-reloadable cluster mTLS listener slot (`None`: loopback-only plaintext).
    pub tls: Option<ClusterTlsSlot>,
}

pub async fn start_user_router(params: UserRouterParams) -> Result<ConsoleHttpServer> {
    let UserRouterParams {
        bind,
        authority,
        console_http,
        user_ops,
        cfg,
        function_region,
        drain_timeout,
        tls,
    } = params;
    let listener = TcpListener::bind(bind).await.map_err(Error::backend)?;
    serve_surface(listener, tls, drain_timeout, move |stopping| {
        UserRouterState {
            authority,
            console_http,
            user_ops,
            cfg,
            function_region,
            stopping,
            active_sse_subscribers: Arc::new(AtomicUsize::new(0)),
        }
    })
}

pub(in crate::router) struct UserRouterState {
    pub(in crate::router) authority: Arc<Authority>,
    console_http: Arc<ConsoleHttpHandler>,
    pub(in crate::router) user_ops: Arc<UserOpsService>,
    pub(in crate::router) cfg: RouterConfig,
    pub(in crate::router) function_region: String,
    pub(in crate::router) stopping: watch::Receiver<bool>,
    pub(in crate::router) active_sse_subscribers: Arc<AtomicUsize>,
}

/// `true` for paths the user binary must never serve or delegate: every non-portal Console API
/// (`/console/api/{snapshot,cluster,admin,ops,autopilot,events,hooks,tables,placement,operations}`
/// and anything else outside `/console/api/user/`), SCIM 2.0 provisioning (`/scim`, `/scim/*`),
/// role/policy administration under `/auth/v1/authz/*` (except the session-scoped `capabilities`
/// probe), `/auth/scim/*`, and `/auth/admin/*`.
pub(super) fn is_blocked_for_user(path: &str) -> bool {
    // Segment matching keeps admin route literals out of the compiled user binary (#717 audit).
    if let Some(rest) = path.strip_prefix("/console/api")
        && (rest.is_empty() || rest.starts_with('/'))
    {
        return !rest.starts_with("/user/");
    }
    if let Some(rest) = path.strip_prefix("/scim")
        && (rest.is_empty() || rest.starts_with('/'))
    {
        return true;
    }
    let Some(rest) = path.strip_prefix("/auth/") else {
        return false;
    };
    let (head, tail) = rest.split_once('/').unwrap_or((rest, ""));
    match head {
        "scim" | "admin" => true,
        "v1" => {
            let (scope, sub) = tail.split_once('/').unwrap_or((tail, ""));
            scope == "authz" && sub != "capabilities"
        }
        _ => false,
    }
}

impl SurfaceRouter for UserRouterState {
    async fn route(&self, req: Request<Incoming>, transport: FrontDoorTransport) -> HttpReply {
        denials::correlate(req, |req| self.dispatch(req, transport)).await
    }
}

impl UserRouterState {
    async fn signed_branch(
        &self,
        req: Request<Incoming>,
    ) -> crate::user_ops::ApiResult<http::Response<super::codec::RouterBoxBody>> {
        use crate::shared::auth_gate::display_principal;
        use contracts::public_api::ServiceId;
        if req.method() != http::Method::POST
            || req.uri().query().is_some()
            || req
                .headers()
                .get_all(http::header::AUTHORIZATION)
                .iter()
                .count()
                != 1
            || req.headers().contains_key("x-amz-target")
        {
            return Err(Error::Unauthorized.into());
        }
        let (parts, incoming) = req.into_parts();
        let body = super::codec::read_json_body(Request::new(incoming)).await?;
        let hash = auth::sigv4::sha256_hex(&body);
        if parts
            .headers
            .get("x-amz-content-sha256")
            .is_some_and(|value| value != hash.as_str())
        {
            return Err(Error::Unauthorized.into());
        }
        let (key, session) = self
            .authority
            .verify_sigv4_session_live(
                auth::SigV4Request {
                    method: "POST",
                    path: parts.uri.path(),
                    query: "",
                    headers: &parts.headers,
                    body: &body,
                },
                &self.function_region,
                &[ServiceId::Branch.sigv4_name()],
            )
            .await?;
        let principal = session
            .authz_principal()
            .cloned()
            .ok_or(Error::Unauthorized)?;
        let caller = user::UserHttpAuth {
            principal: display_principal(&principal),
            cookie: String::new(),
            csrf_token: String::new(),
            signing_access_key: Some(key),
            signing_credential: None,
            authz_principal: Some(principal),
        };
        self.user_ops
            .public_branch(
                &caller,
                session,
                &self.function_region,
                super::codec::parse_json(&body)?,
            )
            .await
    }

    async fn dispatch(&self, req: Request<Incoming>, transport: FrontDoorTransport) -> HttpReply {
        if reject_untrusted_transport(transport) {
            return into_http_reply(super::boxed_text(403, "untrusted transport"));
        }
        let path = req.uri().path();
        if is_blocked_for_user(path) {
            return not_found_reply();
        }
        if contracts::public_api::is_branch_path(path) {
            return into_http_reply(match self.signed_branch(req).await {
                Ok(response) => response,
                Err(err) => map_user_error_response(&err),
            });
        }
        if user::is_user_space_route(path) {
            return into_http_reply(match self.handle_user_space_route(req).await {
                Ok(resp) => resp,
                Err(err) => map_user_error_response(&err),
            });
        }
        let to_console_http = ConsoleHttpHandler::handles_path(path);
        let (auth, branch) = match gate_delegated_request(&self.authority, &self.cfg, &req).await {
            Ok(gate) => gate,
            Err(reply) => return *reply,
        };
        if let Some(id) = denials::replay_id(&req) {
            let id = id.to_owned();
            return match denials::replay(&self.authority, &self.cfg, req, &id).await {
                Ok(reply) => reply,
                Err(error) => into_http_reply(super::map_error_response(&error)),
            };
        }
        if req.uri().path().starts_with("/console/api/user/")
            && let (Some(auth), Some(branch)) = (auth.as_ref(), branch.as_deref())
            && let Err(err) = self
                .user_ops
                .validate_user_branch_selector(auth, Some(branch))
                .await
        {
            return into_http_reply(map_user_error_response(&err));
        }
        if to_console_http {
            self.console_http.handle_http_request(req, transport).await
        } else {
            self.authority.handle_http_request(req, transport).await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::is_blocked_for_user;

    #[test]
    fn user_surface_blocks_every_admin_route_family_and_keeps_portal_and_session_routes() {
        for path in [
            "/console/api",
            "/console/api/",
            "/console/api/snapshot",
            "/console/api/cluster/snapshot",
            "/console/api/admin/branches",
            "/console/api/ops/doctor",
            "/console/api/autopilot/status",
            "/console/api/events/stream",
            "/console/api/hooks",
            "/console/api/hooks/h1",
            "/console/api/tables/t/search",
            "/console/api/placement/preview",
            "/console/api/operations",
            "/console/api/user",
            "/auth/v1/authz",
            "/auth/v1/authz/roles",
            "/auth/v1/authz/capabilities/x",
            "/scim",
            "/scim/",
            "/scim/v2/Users",
            "/scim/v2/Groups",
            "/auth/scim",
            "/auth/scim/v2/Users",
            "/auth/admin",
            "/auth/admin/disable",
        ] {
            assert!(is_blocked_for_user(path), "{path} must be blocked");
        }
        for path in [
            "/",
            "/console/",
            "/console/user/",
            "/console/apix",
            "/console/api/user/endpoints",
            "/console/api/user/objects/download",
            "/auth/session",
            "/auth/local/login",
            "/auth/v1/authz/capabilities",
            "/auth/v1/static-keys",
            "/auth/scimx",
            "/scimx",
            "/auth/v1/authzx",
        ] {
            assert!(!is_blocked_for_user(path), "{path} must not be blocked");
        }
    }
}
