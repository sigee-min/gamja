#![forbid(unsafe_code)]
//! `gamja-console-admin` HTTP surface: Admin Console shell/assets, cluster snapshot + guarded
//! admin ops, autopilot, events/SSE, hooks, ops, shield, tables, and every `/auth/*` route.
//! All User Portal `/console/api/user/*` routes fail closed with `404`.

use super::codec::{
    boxed_text, json_response, parse_as_of_header, read_json_body,
    reject_as_of_for_unsupported_endpoint,
};
use super::{
    BoxBody, ConsoleHttpServer, RouterConfig, SurfaceRouter, console_ui::is_console_ui_api_route,
    enforce_route_requirement, gate_delegated_request, into_http_reply, not_found_reply,
    reject_untrusted_transport, serve_surface, sse_hub,
};
use crate::{
    admin::shield::ConsoleShieldService,
    auth_ops::ConsoleAuthService,
    autopilot_proxy::AutopilotProxy,
    console_http::{ConsoleUi, assets},
    ops_proxy::{OpsProxyService, ports::OpsEventsBackend},
    shared::{
        auth_gate::authorize_http_caller,
        error_mapper::{ApiResult, ConsoleErrorMapper},
        resource_catalogs::ResourceCatalogs,
    },
};
use auth::{
    Authority,
    http::{
        HttpReply, boxed_reply, front_door, front_door::FrontDoorTransport, gateway_denial,
        wire::request_cookie,
    },
};
use bytes::Bytes;
use gateway_kit::http::ClusterTlsSlot;
use http::{Method, Request, Response};
use hyper::body::Incoming;
use model::{Error, Result};
use std::{sync::Arc, time::Duration};
use tokio::net::TcpListener;

/// Admin Console shell mount point.
const ADMIN_CONSOLE_ROOT: &str = "/console/";

pub struct AdminRouterParams {
    pub listener: TcpListener,
    pub authority: Arc<Authority>,
    pub auth_ops: Arc<ConsoleAuthService>,
    pub console_ui: Arc<dyn ConsoleUi>,
    pub autopilot: Arc<AutopilotProxy>,
    pub ops: Arc<OpsProxyService>,
    pub catalogs: Arc<ResourceCatalogs>,
    pub shield: Arc<ConsoleShieldService>,
    pub cfg: RouterConfig,
    pub drain_timeout: Duration,
    /// Hot-reloadable cluster mTLS listener slot (`None`: loopback-only plaintext).
    pub tls: Option<ClusterTlsSlot>,
}

pub fn start_admin_router(params: AdminRouterParams) -> Result<ConsoleHttpServer> {
    let AdminRouterParams {
        listener,
        authority,
        auth_ops,
        console_ui,
        autopilot,
        ops,
        catalogs,
        shield,
        cfg,
        drain_timeout,
        tls,
    } = params;
    serve_surface(listener, tls, drain_timeout, move |stopping| {
        AdminRouterState {
            sse_hub: Arc::new(sse_hub::OutboxSseHub::new(
                Arc::clone(&ops) as Arc<dyn OpsEventsBackend>,
                stopping,
            )),
            authority,
            auth_ops,
            console_ui,
            autopilot,
            ops,
            catalogs,
            shield,
            cfg,
        }
    })
}

pub(in crate::router) struct AdminRouterState {
    pub(in crate::router) authority: Arc<Authority>,
    pub(in crate::router) auth_ops: Arc<ConsoleAuthService>,
    pub(in crate::router) console_ui: Arc<dyn ConsoleUi>,
    pub(in crate::router) autopilot: Arc<AutopilotProxy>,
    pub(in crate::router) ops: Arc<OpsProxyService>,
    pub(in crate::router) catalogs: Arc<ResourceCatalogs>,
    pub(in crate::router) sse_hub: Arc<sse_hub::OutboxSseHub>,
    pub(in crate::router) shield: Arc<ConsoleShieldService>,
    pub(in crate::router) cfg: RouterConfig,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::router) enum AdminRouteMethod {
    Get,
    Post,
    Put,
    Other,
}

impl AdminRouteMethod {
    pub(in crate::router) fn from_http(method: &Method) -> Self {
        match *method {
            Method::GET => Self::Get,
            Method::POST => Self::Post,
            Method::PUT => Self::Put,
            _ => Self::Other,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(in crate::router) struct AdminRouteCtx<'a> {
    pub(in crate::router) method: AdminRouteMethod,
    pub(in crate::router) path: &'a str,
    pub(in crate::router) query: &'a str,
    pub(in crate::router) body_bytes: &'a [u8],
    pub(in crate::router) principal: &'a str,
}

/// `true` for User Portal routes the admin binary must never serve: `/console/api/user/*`.
pub(super) fn is_blocked_for_admin(path: &str) -> bool {
    path.strip_prefix("/console/api/")
        .and_then(|rest| rest.strip_prefix("user"))
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

impl SurfaceRouter for AdminRouterState {
    async fn route(&self, req: Request<Incoming>, transport: FrontDoorTransport) -> HttpReply {
        if reject_untrusted_transport(transport) {
            return into_http_reply(boxed_text(403, "untrusted transport"));
        }
        let path = req.uri().path();
        if is_blocked_for_admin(path) {
            return not_found_reply();
        }
        if is_console_ui_api_route(path) {
            return into_http_reply(match self.handle_console_ui_api(req).await {
                Ok(resp) => resp,
                Err(err) => ConsoleErrorMapper::user_to_response(&err),
            });
        }
        if is_admin_console_route(path) {
            return into_http_reply(match self.handle_admin_console_route(req).await {
                Ok(resp) => resp,
                Err(err) => ConsoleErrorMapper::user_to_response(&err),
            });
        }
        let is_static_or_ops = path == assets::CONSOLE_OPERATIONS_PATH
            || (!path.starts_with("/console/api/")
                && (path == "/" || path == "/console" || path.starts_with("/console/")));
        if let Err(reply) = gate_delegated_request(&self.authority, &self.cfg, &req).await {
            return *reply;
        }
        if is_static_or_ops {
            self.handle_static_or_operations(req, transport).await
        } else {
            self.authority.handle_http_request(req, transport).await
        }
    }
}

impl AdminRouterState {
    /// Admin shell/assets and `POST /console/api/operations` with the same HTTP slot, transport,
    /// and Origin checks the relocated console handler enforced.
    async fn handle_static_or_operations(
        &self,
        req: Request<Incoming>,
        transport: FrontDoorTransport,
    ) -> HttpReply {
        let Ok(_permit) = self.authority.try_acquire_http_slot() else {
            return boxed_reply(auth::http::wire::text(503, "busy"));
        };
        if reject_untrusted_transport(transport) {
            return boxed_reply(auth::http::wire::text(403, "untrusted transport"));
        }
        let result = tokio::time::timeout(Duration::from_secs(10), self.static_or_operations(req))
            .await
            .unwrap_or_else(|_| Err(Error::ResourceExhausted("request deadline exceeded".into())));
        boxed_reply(match result {
            Ok(response) => response,
            Err(Error::ResourceExhausted(_)) => {
                auth::http::wire::text(503, "request deadline exceeded")
            }
            Err(error) => {
                let (status, message) = gateway_denial(&error);
                auth::http::wire::text(status, message)
            }
        })
    }

    async fn static_or_operations(
        &self,
        req: Request<Incoming>,
    ) -> Result<Response<http_body_util::Full<Bytes>>> {
        let method = req.method().clone();
        let path = req.uri().path().to_owned();
        if req.uri().query().is_some_and(|q| q.len() > 8192) {
            return Err(Error::InvalidArgument("query too long".into()));
        }
        if method == Method::POST && path == assets::CONSOLE_OPERATIONS_PATH {
            front_door::CsrfOriginGuard::new(
                &self
                    .authority
                    .public_origin()
                    .origin()
                    .ascii_serialization(),
            )?
            .verify_origin(req.headers())?;
            let cookie = request_cookie(&req, contracts::headers::CONSOLE_SESSION_COOKIE)
                .unwrap_or_default();
            let csrf = front_door::single_header(req.headers(), "x-csrf-token")
                .unwrap_or("")
                .to_owned();
            return assets::console_operations_response(
                &self.authority,
                self.console_ui.as_ref(),
                req,
                &cookie,
                &csrf,
            )
            .await;
        }
        assets::console_static_response(
            ADMIN_CONSOLE_ROOT,
            dashboard::assets::get_admin_asset,
            &method,
            &path,
        )?
        .ok_or(Error::NotFound)
    }

    async fn handle_admin_console_route(
        &self,
        req: Request<Incoming>,
    ) -> ApiResult<Response<BoxBody>> {
        let session = authorize_http_caller(
            &self.authority,
            &self.cfg.security_sync,
            req.method(),
            req.headers(),
            &self.cfg.public_origin,
        )
        .await?;

        let as_of_hdr = parse_as_of_header(req.headers())?;
        reject_as_of_for_unsupported_endpoint(req.method(), as_of_hdr)?;

        let method = AdminRouteMethod::from_http(req.method());
        let is_get = method == AdminRouteMethod::Get;
        let is_post = method == AdminRouteMethod::Post;
        let is_put = method == AdminRouteMethod::Put;
        let path = req.uri().path().to_owned();
        let raw_query = req.uri().query().unwrap_or("");
        enforce_route_requirement(&self.authority, &session, req.method(), &path, raw_query)
            .await?;

        if is_get && path == "/console/api/events/stream" {
            let last_event_id = req
                .headers()
                .get("last-event-id")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<u64>().ok());
            return Ok(self
                .handle_sse(req.uri().query().unwrap_or(""), last_event_id)
                .await?);
        }
        let query = if is_get
            && (matches!(
                path.as_str(),
                "/console/api/events/outbox" | "/console/api/ops/telemetry"
            ) || path == "/console/api/admin/branches"
                || path.starts_with("/console/api/admin/branches/")
                || path == "/console/api/admin/projections"
                || path.starts_with("/console/api/admin/projections/")
                || path == "/console/api/admin/autorag"
                || path.starts_with("/console/api/admin/autorag/"))
        {
            Some(req.uri().query().unwrap_or("").to_owned())
        } else {
            None
        };
        let body_bytes = if is_post || is_put {
            read_json_body(req).await?
        } else {
            Bytes::new()
        };

        if path == "/console/api/autopilot" || path.starts_with("/console/api/autopilot/") {
            return Ok(self.handle_autopilot(method, &path, body_bytes).await?);
        }

        let admin_ctx = AdminRouteCtx {
            method,
            path: &path,
            query: query.as_deref().unwrap_or(""),
            body_bytes: &body_bytes,
            principal: &session.principal,
        };

        let val = if path == "/console/api/admin/branches"
            || path.starts_with("/console/api/admin/branches/")
        {
            let owner = match &session.authz_principal {
                Some(principal) => contracts::branch::BranchOwner::try_from(principal),
                None => contracts::branch::BranchOwner::parse(&session.principal),
            }
            .map_err(|_| {
                crate::shared::error_mapper::UserApiError::Forbidden(
                    "invalid authenticated principal for branch authorization",
                )
            })?;
            self.handle_admin_branches(
                is_get,
                is_post,
                &path,
                query.as_deref().unwrap_or(""),
                &body_bytes,
                owner,
            )
            .await?
        } else if path == "/console/api/admin/projections"
            || path.starts_with("/console/api/admin/projections/")
        {
            self.handle_admin_projections(
                is_get,
                is_post,
                &path,
                query.as_deref().unwrap_or(""),
                &body_bytes,
                &session.principal,
            )
            .await?
        } else if path == "/console/api/admin/autorag"
            || path.starts_with("/console/api/admin/autorag/")
        {
            self.handle_admin_autorag(
                is_get,
                is_post,
                &path,
                query.as_deref().unwrap_or(""),
                &body_bytes,
                &session.principal,
            )
            .await?
        } else if path == "/console/api/admin/platform-tables"
            || path.starts_with("/console/api/admin/platform-tables/")
        {
            self.handle_admin_platform_tables(is_get, &path).await?
        } else if path.starts_with("/console/api/admin/auth/") {
            self.handle_admin_auth(admin_ctx).await?
        } else if path.starts_with("/console/api/admin/shield/") {
            self.handle_admin_shield(admin_ctx).await?
        } else if path.starts_with("/console/api/events/")
            || path == "/console/api/hooks"
            || path.starts_with("/console/api/hooks/")
        {
            self.handle_events_and_hooks(
                is_get,
                is_post,
                &path,
                query.as_deref().unwrap_or(""),
                &body_bytes,
            )
            .await?
        } else if path.starts_with("/console/api/ops/") {
            self.handle_ops(admin_ctx).await?
        } else if is_post && path.starts_with("/console/api/tables/") {
            self.handle_table_search(&path, &body_bytes).await?
        } else {
            return Err(Error::NotFound.into());
        };

        Ok(json_response(&val)?)
    }
}

fn is_admin_console_route(path: &str) -> bool {
    path == "/console/api/autopilot"
        || path.starts_with("/console/api/autopilot/")
        || path == "/console/api/admin/branches"
        || path.starts_with("/console/api/admin/branches/")
        || path == "/console/api/admin/projections"
        || path.starts_with("/console/api/admin/projections/")
        || path == "/console/api/admin/autorag"
        || path.starts_with("/console/api/admin/autorag/")
        || path == "/console/api/admin/platform-tables"
        || path.starts_with("/console/api/admin/platform-tables/")
        || path.starts_with("/console/api/admin/auth/")
        || path.starts_with("/console/api/admin/shield/")
        || path == "/console/api/events/stream"
        || path == "/console/api/events/outbox"
        || path == "/console/api/hooks"
        || path.starts_with("/console/api/hooks/")
        || path.starts_with("/console/api/ops/")
        || path.starts_with("/console/api/tables/")
}

#[cfg(test)]
mod tests {
    use super::super::{RouterConfig, gate_delegated_request};
    use super::is_blocked_for_admin;
    use crate::console_http::assets::CONSOLE_OPERATIONS_PATH;
    use auth::{Authority, Config};
    use gateway_kit::security::{DEFAULT_SECURITY_MAX_STALENESS_MS, SecuritySyncTracker};
    use http::{Method, Request};
    use std::{
        net::{IpAddr, Ipv4Addr},
        sync::Arc,
    };

    #[test]
    fn admin_surface_blocks_only_user_portal_api() {
        for path in [
            "/console/api/user",
            "/console/api/user/endpoints",
            "/console/api/user/uploads/command",
            "/console/api/user/objects/download",
        ] {
            assert!(is_blocked_for_admin(path), "{path} must be blocked");
        }
        for path in [
            "/console/",
            "/console/api/admin/branches",
            "/console/api/userx",
            "/auth/v1/authz/roles",
            "/auth/scim/v2/Users",
            "/scim/v2/Users",
            "/scim/v2/Groups",
        ] {
            assert!(!is_blocked_for_admin(path), "{path} must not be blocked");
        }
    }

    #[tokio::test]
    async fn post_console_operations_enforces_auth_and_security_freshness_via_single_gate() {
        let origin = "https://console.example.test";
        let mut auth_cfg = Config::new(origin).unwrap();
        auth_cfg.providers.bootstrap_admin_password =
            Some(zeroize::Zeroizing::new("Admin-Test-Pass-1234!".into()));
        let authority = Authority::new(crate::shared::tests::test_tables(), auth_cfg)
            .await
            .unwrap();
        crate::shared::auth_gate::ensure_root_admin_role(&authority)
            .await
            .unwrap();
        let sess = authority
            .local_login(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                "admin",
                zeroize::Zeroizing::new("Admin-Test-Pass-1234!".into()),
            )
            .await
            .unwrap();

        let make_cfg = |tracker: SecuritySyncTracker| RouterConfig {
            public_origin: origin.to_owned(),
            security_sync: Arc::new(tracker),
        };
        let authed_req = || {
            Request::builder()
                .method(Method::POST)
                .uri(CONSOLE_OPERATIONS_PATH)
                .header("origin", origin)
                .header("cookie", format!("gamja_session={}", sess.cookie))
                .header("x-csrf-token", &sess.csrf_token)
                .body(())
                .unwrap()
        };

        // 1. Unauthorized caller (fresh security sync, no credentials) -> 401.
        let fresh =
            SecuritySyncTracker::new(model::time::now_ms(), DEFAULT_SECURITY_MAX_STALENESS_MS);
        let unauth_req = Request::builder()
            .method(Method::POST)
            .uri(CONSOLE_OPERATIONS_PATH)
            .header("origin", origin)
            .body(())
            .unwrap();
        let err = gate_delegated_request(&authority, &make_cfg(fresh), &unauth_req)
            .await
            .expect_err("unauthenticated POST /console/api/operations must fail closed");
        assert_eq!(err.status(), 401);

        // 2. Never-synced security tracker -> 401 even with a valid admin session.
        let never_synced = SecuritySyncTracker::new(0, DEFAULT_SECURITY_MAX_STALENESS_MS);
        let err = gate_delegated_request(&authority, &make_cfg(never_synced), &authed_req())
            .await
            .expect_err("never-synced POST /console/api/operations must fail closed");
        assert_eq!(err.status(), 401);

        // 3. Stale security sync tracker -> 401 even with a valid admin session.
        let stale = SecuritySyncTracker::new(
            model::time::now_ms() - DEFAULT_SECURITY_MAX_STALENESS_MS - 1_000,
            DEFAULT_SECURITY_MAX_STALENESS_MS,
        );
        let err = gate_delegated_request(&authority, &make_cfg(stale), &authed_req())
            .await
            .expect_err("stale security sync on POST /console/api/operations must fail closed");
        assert_eq!(err.status(), 401);

        // 4. Fresh security sync + valid admin session passes the gate.
        let fresh_ok =
            SecuritySyncTracker::new(model::time::now_ms(), DEFAULT_SECURITY_MAX_STALENESS_MS);
        let (auth, _) = gate_delegated_request(&authority, &make_cfg(fresh_ok), &authed_req())
            .await
            .expect("fresh admin session must pass gate");
        assert!(auth.is_some());
    }
}
