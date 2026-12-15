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
    pub id_vault_region: String,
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
        id_vault_region,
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
            id_vault_region,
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
    id_vault_region: String,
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

// The auth owner consumes this server-only route requirement and verifies the
// signature against the bounded body before constructing any owner plan.
fn stack_gate<B>(
    req: &Request<B>,
    cfg: &RouterConfig,
    region: &str,
    transport: FrontDoorTransport,
) -> Result<auth::authz::http::StackIamGate> {
    use super::requirements::{ResolvedRequirement, resolve_route_requirement};
    crate::shared::auth_gate::ensure_security_fresh(&cfg.security_sync)?;
    let path = req.uri().path();
    if req.uri().query().is_some()
        || super::parse_branch_header(req.headers())?.is_some()
        || parse_as_of_header(req.headers())?.is_some()
        || req.headers().contains_key(http::header::COOKIE)
        || req.headers().contains_key("x-csrf-token")
        || !req.headers().contains_key(http::header::AUTHORIZATION)
        || !matches!(
            path.strip_prefix("/auth/v1/authz/")
                .and_then(|s| s.split('/').next()),
            Some("policies" | "roles")
        )
    {
        return Err(Error::Unauthorized);
    }
    front_door::CsrfOriginGuard::new(&cfg.public_origin)?
        .verify_mutation_origin(req.method(), req.headers())?;
    let Some(ResolvedRequirement::Authorize { action, resource }) =
        resolve_route_requirement(req.method(), path, "")
    else {
        return Err(Error::Unauthorized);
    };
    if !matches!(
        action,
        "iam:CreatePolicy"
            | "iam:UpdatePolicy"
            | "iam:GetPolicy"
            | "iam:DeletePolicy"
            | "iam:CreateRole"
            | "iam:UpdateRole"
            | "iam:GetRole"
            | "iam:DeleteRole"
    ) {
        return Err(Error::Unauthorized);
    }
    Ok(auth::authz::http::StackIamGate {
        action,
        resource: resource.into_owned(),
        region: region.into(),
        transport,
        sync_deadline_ms: cfg
            .security_sync
            .last_sync_at_ms()
            .saturating_add(cfg.security_sync.max_staleness_ms())
            .saturating_add(1),
    })
}

impl SurfaceRouter for AdminRouterState {
    async fn route(&self, mut req: Request<Incoming>, transport: FrontDoorTransport) -> HttpReply {
        if reject_untrusted_transport(transport) {
            return into_http_reply(boxed_text(403, "untrusted transport"));
        }
        let path = req.uri().path();
        if is_blocked_for_admin(path) {
            return not_found_reply();
        }
        if req
            .headers()
            .contains_key(contracts::headers::STACK_MUTATION)
        {
            let Ok(gate) = stack_gate(&req, &self.cfg, &self.id_vault_region, transport) else {
                return into_http_reply(boxed_text(403, "invalid stack request"));
            };
            req.extensions_mut().insert(gate);
            req.extensions_mut()
                .insert(self.ops.provider().agent_pool().clone());
            return self.authority.handle_http_request(req, transport).await;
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
                None => self
                    .authority
                    .checked_branch_owner(&session.cookie)
                    .await
                    .map(|(owner, _)| owner),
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
                &session,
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

    #[tokio::test]
    async fn stack_iam_admin_gate_binds_region_route_and_live_identity() -> model::Result<()> {
        use auth::{SigV4Request, sigv4::sign_request, static_key::CreateStaticKeyRequest};
        use contracts::{
            headers::STACK_MUTATION,
            stack_rpc::{
                Lease, StackTarget,
                mutation::{Action, Kind, MutationContext},
            },
            table::platform_specs::*,
        };
        use transport::public_client::credentials::Credentials;
        let origin = "https://console.example.test";
        let tables = crate::shared::tests::test_tables();
        tables.ensure_tables(&[
            auth_policies_spec(),
            auth_resource_policies_spec(),
            shield_quarantine_spec(),
        ])?;
        let mut auth_cfg = Config::new(origin)?;
        auth_cfg.providers.bootstrap_admin_password =
            Some(zeroize::Zeroizing::new("Admin-Test-Pass-1234!".into()));
        let auth = Authority::new(tables.clone(), auth_cfg).await?;
        let boundary =
            gateway_kit::http::test_support::stack::Boundary::new(auth.clone(), tables.clone());
        boundary.deny(false)?;
        let (pool, _server) = boundary.serve(pki::PeerRole::Console)?;
        let cfg = RouterConfig {
            public_origin: origin.into(),
            security_sync: Arc::new(SecuritySyncTracker::new(
                model::time::now_ms(),
                DEFAULT_SECURITY_MAX_STALENESS_MS,
            )),
        };
        let transport =
            super::FrontDoorTransport::resolved(Some(Ipv4Addr::LOCALHOST.into()), Some(true));
        let config = crate::config::ConsoleConfig::from_env_with(|k| match k {
            "GAMJA_ID_VAULT_REGION" => Some("eu-west-2".into()),
            "GAMJA_FUNCTION_REGION" => Some("ap-south-1".into()),
            _ => None,
        })?;
        assert_eq!(config.id_vault_region, "eu-west-2");
        assert_eq!(config.function_region, "ap-south-1");
        let session = auth
            .local_login(
                Ipv4Addr::LOCALHOST.into(),
                "admin",
                zeroize::Zeroizing::new("Admin-Test-Pass-1234!".into()),
            )
            .await?;
        let path = "/auth/v1/authz/policies";
        let cookie = Request::post(path)
            .header("cookie", format!("gamja_session={}", session.cookie))
            .header("origin", origin)
            .body(())
            .unwrap();
        assert!(gate_delegated_request(&auth, &cfg, &cookie).await.is_err());
        for (kind, route) in [
            (Kind::IamPolicy, path),
            (Kind::IamRole, "/auth/v1/authz/roles"),
        ] {
            for (suffix, action, permitted) in
                [("allowed", "*", true), ("denied", "s3:GetObject", false)]
            {
                let key=auth.create_static_key_as_root(CreateStaticKeyRequest{
                    name:format!("deployment-{suffix}-{}",route.len()), description:String::new(),namespace:None,role_arn:None,
                    policy_json:Some(serde_json::json!({"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":action,"Resource":"*"}]}).to_string()),expires_at:None
                }).await?;
                let creds = Credentials {
                    access_key_id: key.access_key,
                    secret_access_key: key.secret_access_key,
                    session_token: None,
                    expires_at: None,
                };
                let body = bytes::Bytes::from_static(if kind == Kind::IamRole {
                    br#"{"name":"orders","trust_policy_json":{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"Service":"lambda.amazonaws.com"}}]}}"#
                } else {
                    br#"{"name":"orders","policy_json":{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}}"#
                });
                let mut context = MutationContext {
                    target: StackTarget::new("root", "catalog", "main"),
                    lease: Lease {
                        holder: "a".into(),
                        token: "one".into(),
                        expires_at_ms: u64::MAX,
                    },
                    kind,
                    logical: "orders".into(),
                    name: "orders".into(),
                    action: Action::Create,
                    expected_revision: None,
                    operation_id: "ab".repeat(32),
                    dependencies: Default::default(),
                    payload: model::ChunkId::from_bytes(&body).0,
                };
                for (region, account) in [
                    ("eu-west-2", "root"),
                    ("ap-south-1", "root"),
                    ("eu-west-2", "foreign"),
                ] {
                    context.target.account = account.into();
                    let mut req = Request::post(route)
                        .header("host", "console.example.test")
                        .header("origin", origin)
                        .header(STACK_MUTATION, context.encode(&body)?)
                        .body(body.clone())
                        .unwrap();
                    sign_request(&mut req, &creds, region, "iam", model::time::now_secs())?;
                    let gate = super::stack_gate(&req, &cfg, &config.id_vault_region, transport)?;
                    let signed = SigV4Request {
                        method: "POST",
                        path: route,
                        query: "",
                        headers: req.headers(),
                        body: &body,
                    };
                    let result = gate.authorize(&auth, signed).await;
                    assert_eq!(
                        result.is_ok(),
                        permitted && region == "eu-west-2" && account == "root"
                    );
                    assert!(
                        gate.authorize(
                            &auth,
                            SigV4Request {
                                path: "/auth/v1/authz/namespaces",
                                ..signed
                            }
                        )
                        .await
                        .is_err()
                    );
                    if result.is_ok() {
                        let store = auth.authz_store();
                        let read_counts = || -> model::Result<_> {
                            use contracts::table::{GetItemReq, KeyScalar, TableKey};
                            Ok(tables
                                .tables()
                                .get_item(&GetItemReq {
                                    table_id: tables.ensure_table(&auth_policies_spec())?,
                                    key: TableKey {
                                        pk: KeyScalar::String("ns:root".into()),
                                        sk: Some(KeyScalar::String("meta/counts".into())),
                                    },
                                    consistent_read: true,
                                    projection_expr: None,
                                    expr_attr_names: Default::default(),
                                })?
                                .item
                                .unwrap())
                        };
                        use contracts::stack_rpc::iam::{Observation, Observe};
                        use http_body_util::{BodyExt, Full};
                        let item = format!("{route}/root/orders");
                        let read = Observe {
                            target: context.target.clone(),
                            lease: context.lease.clone(),
                            kind,
                            name: context.name.clone(),
                        };
                        let signed_get = |uri: &str,
                                          binding: &str,
                                          key: &Credentials|
                         -> model::Result<_> {
                            let mut req = Request::get(uri)
                                .header("host", "console.example.test")
                                .header(STACK_MUTATION, binding)
                                .body(bytes::Bytes::new())
                                .unwrap();
                            sign_request(&mut req, key, region, "iam", model::time::now_secs())?;
                            Ok(req)
                        };
                        let send = async |mut req: Request<bytes::Bytes>| -> model::Result<_> {
                            if req.headers().contains_key(STACK_MUTATION) {
                                let gate = super::stack_gate(&req, &cfg, region, transport)?;
                                req.extensions_mut().insert(gate);
                                req.extensions_mut().insert(pool.clone());
                            }
                            let response = auth
                                .handle_buffered_http_request(req.map(Full::new), transport)
                                .await;
                            Ok((
                                response.status(),
                                response.into_body().collect().await.unwrap().to_bytes(),
                            ))
                        };
                        let cookie_get = || {
                            Request::get(&item)
                                .header("cookie", format!("gamja_session={}", session.cookie))
                                .body(bytes::Bytes::new())
                                .unwrap()
                        };
                        let observe =
                            async || -> model::Result<Option<Observation<serde_json::Value>>> {
                                let before = (store.epoch()?, read_counts()?);
                                let (status, raw) =
                                    send(signed_get(&item, &read.encode()?, &creds)?).await?;
                                assert!(status.is_success(), "{status}: {raw:?}");
                                let live: Option<Observation<serde_json::Value>> =
                                    serde_json::from_slice(&raw).unwrap();
                                let (status, raw) = send(cookie_get()).await?;
                                if let Some(row) = &live {
                                    assert!(status.is_success(), "{status}: {raw:?}");
                                    assert_eq!(
                                        row.document,
                                        serde_json::from_slice::<serde_json::Value>(&raw).unwrap()
                                    );
                                    assert_eq!(row.arn, read.entity()?.arn);
                                } else {
                                    assert_eq!(status, http::StatusCode::NOT_FOUND);
                                }
                                assert_eq!(before, (store.epoch()?, read_counts()?));
                                Ok(live)
                            };
                        assert!(observe().await?.is_none());
                        let initial = read_counts()?;
                        let (status, raw) = send(req.clone()).await?;
                        assert!(status.is_success(), "{status}: {raw:?}");
                        let present = || -> model::Result<bool> {
                            Ok(if kind == Kind::IamRole {
                                store.get_role("root", "orders")?.is_some()
                            } else {
                                store.get_policy("root", "orders")?.is_some()
                            })
                        };
                        assert!(present()?);
                        let epoch = store.epoch()?;
                        let counts = read_counts()?;
                        assert_ne!(counts, initial);
                        let owner = format!(
                            "{}/{epoch}",
                            contracts::stack_rpc::iam::Target::new(&context)?.arn
                        );
                        // A live row cannot satisfy receipt recovery on its own.
                        let mut recover = context.clone();
                        recover.action = Action::Recover;
                        let (status, raw) =
                            send(signed_get(&item, &recover.encode(&[])?, &creds)?).await?;
                        assert!(status.is_success());
                        assert!(matches!(
                            contracts::stack_rpc::decode(&raw)?,
                            contracts::stack_rpc::mutation::ServiceReply::Missing
                        ));
                        let live = observe().await?.unwrap();
                        assert_eq!(live.incarnation.as_ref(), Some(&owner));
                        assert_eq!(live.revision, epoch);
                        for (op, delete, revision, ok) in [
                            (2, false, epoch + 1, false),
                            (3, false, epoch, true),
                            (4, true, epoch, false),
                            (5, true, epoch + 1, true),
                        ] {
                            let mut c = context.clone();
                            c.operation_id = format!("{op:064x}");
                            c.expected_revision = Some(revision);
                            c.action = if delete {
                                Action::Delete(owner.clone())
                            } else {
                                Action::Update(owner.clone())
                            };
                            let data = if delete {
                                bytes::Bytes::new()
                            } else {
                                body.clone()
                            };
                            c.payload = model::ChunkId::from_bytes(&data).0;
                            let mut change = Request::builder()
                                .method(if delete { Method::DELETE } else { Method::PUT })
                                .uri(format!("{route}/root/orders"))
                                .header("host", "console.example.test")
                                .header("origin", origin)
                                .header(STACK_MUTATION, c.encode(&data)?)
                                .body(data)
                                .unwrap();
                            sign_request(
                                &mut change,
                                &creds,
                                region,
                                "iam",
                                model::time::now_secs(),
                            )?;
                            let before = store.epoch()?;
                            let (status, raw) = send(change).await?;
                            assert_eq!(status.is_success(), ok, "{op}: {status}: {raw:?}");
                            assert_eq!(store.epoch()?, before + u64::from(ok));
                            assert_eq!(present()?, !(ok && delete));
                            assert_eq!(
                                &read_counts()?,
                                if ok && delete { &initial } else { &counts }
                            );
                        }
                        assert!(observe().await?.is_none());

                        // A new create at the old path has its own incarnation.
                        let mut replacement = context.clone();
                        replacement.operation_id = format!("{:064x}", 6);
                        let mut create = Request::post(route)
                            .header("host", "console.example.test")
                            .header("origin", origin)
                            .header(STACK_MUTATION, replacement.encode(&body)?)
                            .body(body.clone())
                            .unwrap();
                        sign_request(&mut create, &creds, region, "iam", model::time::now_secs())?;
                        assert!(send(create).await?.0.is_success());
                        let new = observe().await?.unwrap();
                        assert_ne!(new.incarnation.as_ref(), Some(&owner));
                        assert!(new.incarnation.is_some());
                        assert!(new.revision > epoch);

                        // An ordinary edit discards ownership and has no publication receipt.
                        let mut edited: serde_json::Value = serde_json::from_slice(&body).unwrap();
                        edited["description"] = "external-change".into();
                        let edit = Request::put(&item)
                            .header("origin", origin)
                            .header("cookie", format!("gamja_session={}", session.cookie))
                            .header("x-csrf-token", &session.csrf_token)
                            .header("content-type", "application/json")
                            .body(serde_json::to_vec(&edited).unwrap().into())
                            .unwrap();
                        let (status, raw) = send(edit).await?;
                        assert!(status.is_success(), "{status}: {raw:?}");
                        let external = observe().await?.unwrap();
                        assert_eq!(external.document["description"], "external-change");
                        assert!(external.incarnation.is_none());
                        assert!(external.revision > new.revision);

                        let denied = async |req| -> model::Result<()> {
                            let (status, raw) = send(req).await?;
                            assert!(status.is_client_error(), "{status}: {raw:?}");
                            let text = String::from_utf8_lossy(&raw);
                            assert!(
                                !text.contains("external-change") && !text.contains("policy_json")
                            );
                            Ok(())
                        };
                        let binding = read.encode()?;
                        let mut foreign = read.clone();
                        foreign.target.account = "foreign".into();
                        denied(signed_get(
                            &format!("{route}/foreign/orders"),
                            &foreign.encode()?,
                            &creds,
                        )?)
                        .await?;
                        denied(signed_get(
                            &format!("{route}/root/other"),
                            &binding,
                            &creds,
                        )?)
                        .await?;
                        denied(signed_get(
                            &item,
                            &binding.replace("observe.", "unknown."),
                            &creds,
                        )?)
                        .await?;
                        let mut unsigned = Request::get(&item)
                            .header("host", "console.example.test")
                            .body(bytes::Bytes::new())
                            .unwrap();
                        sign_request(
                            &mut unsigned,
                            &creds,
                            region,
                            "iam",
                            model::time::now_secs(),
                        )?;
                        unsigned
                            .headers_mut()
                            .insert(STACK_MUTATION, binding.parse().unwrap());
                        denied(unsigned).await?;
                        let mut unbound = signed_get(&item, &binding, &creds)?;
                        unbound.headers_mut().remove(STACK_MUTATION);
                        denied(unbound).await?;
                        for header in ["cookie", "x-csrf-token"] {
                            let mut mixed = signed_get(&item, &binding, &creds)?;
                            mixed.headers_mut().insert(header, "mixed".parse().unwrap());
                            assert!(super::stack_gate(&mixed, &cfg, region, transport).is_err());
                        }
                        let arn = read.entity()?.arn;
                        for (label, action, resource) in [
                            (
                                "writer",
                                if kind == Kind::IamRole {
                                    "iam:UpdateRole"
                                } else {
                                    "iam:UpdatePolicy"
                                },
                                arn.clone(),
                            ),
                            (
                                "other",
                                kind.iam_read_permission()?,
                                arn.replace("orders", "other"),
                            ),
                        ] {
                            let key = auth.create_static_key_as_root(CreateStaticKeyRequest {
                                name: format!("{label}-{}", route.len()), description: String::new(), namespace: None, role_arn: None,
                                policy_json: Some(serde_json::json!({"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":action,"Resource":resource}]}).to_string()), expires_at: None,
                            }).await?;
                            let limited = Credentials {
                                access_key_id: key.access_key,
                                secret_access_key: key.secret_access_key,
                                session_token: None,
                                expires_at: None,
                            };
                            denied(signed_get(&item, &binding, &limited)?).await?;
                        }
                        let cached = signed_get(&item, &binding, &creds)?;
                        auth.revoke_static_key(
                            &session.cookie,
                            &session.csrf_token,
                            &creds.access_key_id,
                        )
                        .await?;
                        denied(cached).await?;
                    }
                    let stale = RouterConfig {
                        public_origin: origin.into(),
                        security_sync: Arc::new(SecuritySyncTracker::new(
                            0,
                            DEFAULT_SECURITY_MAX_STALENESS_MS,
                        )),
                    };
                    assert!(super::stack_gate(&req, &stale, region, transport).is_err());
                    req.headers_mut()
                        .insert("authorization", "invalid".parse().unwrap());
                    assert!(
                        gate.authorize(
                            &auth,
                            SigV4Request {
                                method: "POST",
                                path: route,
                                query: "",
                                headers: req.headers(),
                                body: &body
                            }
                        )
                        .await
                        .is_err()
                    );
                    req.headers_mut()
                        .insert("cookie", "gamja_session=mixed".parse().unwrap());
                    assert!(super::stack_gate(&req, &cfg, region, transport).is_err());
                }
            }
        }
        Ok(())
    }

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
