#![forbid(unsafe_code)]
//! `gamja-console-admin` HTTP surface: Admin Console shell/assets, cluster snapshot + guarded
//! admin ops, autopilot, events/SSE, hooks, ops, shield, tables, and every `/auth/*` route.
//! All User Portal `/console/api/user/*` routes fail closed with `404`.

use super::{
    BoxBody, ConsoleHttpServer, RouterConfig, SurfaceRouter,
    codec::{
        boxed_text, bytes_response, json_response, parse_as_of_header, parse_json, read_json_body,
        reject_as_of_for_unsupported_endpoint, to_val,
    },
    enforce_resolved_requirement, gate_delegated_request, into_http_reply, not_found_reply,
    reject_untrusted_transport,
    requirements::{ResolvedRequirement, resolve_policy},
    requirements_admin::{AdminHandler, match_admin_route, resolve_admin_requirement},
    serve_surface, sse_hub,
};
use crate::{
    admin::shield::ConsoleShieldService,
    auth_ops::ConsoleAuthService,
    autopilot_proxy::AutopilotProxy,
    console_http::{ConsoleUi, assets},
    ops_proxy::{OpsProxyService, ports::OpsEventsBackend},
    projection_ops::parse_create_projection_payload,
    shared::{
        auth_gate::{ConsoleHttpAuth, authorize_http_caller},
        error_mapper::{ApiResult, ConsoleErrorMapper, UserApiError},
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
use contracts::{
    security_shield::ShieldPolicyUpdate,
    unified_view::{DeleteProjectionReq, ProjectionId},
};
use gateway_kit::http::ClusterTlsSlot;
use http::{HeaderValue, Method, Request, Response, StatusCode};
use hyper::body::Incoming;
use model::{Error, Result};
use std::{sync::Arc, time::Duration};
use tokio::net::TcpListener;
use transport::{QuarantineRequest, RestoreWormRequest, SealWormRequest, UnquarantineRequest};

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
    let origin_guard = front_door::CsrfOriginGuard::new(&cfg.public_origin)?;
    if front_door::CsrfOriginGuard::is_mutation_method(req.method()) {
        origin_guard.verify_optional_origin(req.headers())?;
    }
    let Some(ResolvedRequirement::Authorize { action, resource }) =
        resolve_admin_requirement(req.method(), path, "")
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
        let is_static_or_ops = path == assets::CONSOLE_OPERATIONS_PATH
            || (!path.starts_with("/console/api/")
                && (path == "/" || path == "/console" || path.starts_with("/console/")));
        if !is_static_or_ops && path.starts_with("/console/api/") {
            return into_http_reply(match self.handle_admin_api(req).await {
                Ok(resp) => resp,
                Err(err) => ConsoleErrorMapper::user_to_response(&err),
            });
        }
        if let Err(reply) =
            gate_delegated_request(&self.authority, &self.cfg, &req, resolve_admin_requirement)
                .await
        {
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

    async fn handle_admin_api(&self, req: Request<Incoming>) -> ApiResult<Response<BoxBody>> {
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

        let method = req.method().clone();
        let path = req.uri().path().to_owned();
        let query = req.uri().query().unwrap_or("").to_owned();
        let Some((route, seg)) = match_admin_route(&method, &path) else {
            return Err(Error::NotFound.into());
        };
        let resolved = resolve_policy(route.policy, route.path, &path, &query);
        enforce_resolved_requirement(&self.authority, &session, resolved).await?;
        if method == Method::HEAD {
            return Err(Error::NotFound.into());
        }

        if route.handler == AdminHandler::EventsSse {
            let last_event_id = req
                .headers()
                .get("last-event-id")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<u64>().ok());
            return Ok(self.handle_sse(&query, last_event_id).await?);
        }

        let body_bytes = if matches!(method, Method::POST | Method::PUT) {
            read_json_body(req).await?
        } else {
            Bytes::new()
        };

        let json_ct = HeaderValue::from_static("application/json; charset=utf-8");
        match route.handler {
            AdminHandler::UiSnapshot => {
                let bytes = self.console_ui.snapshot().await?;
                return Ok(bytes_response(StatusCode::OK, json_ct, Bytes::from(bytes)));
            }
            AdminHandler::UiClusterSnapshot => {
                let bytes = self.console_ui.cluster_snapshot().await?;
                return Ok(bytes_response(StatusCode::OK, json_ct, Bytes::from(bytes)));
            }
            AdminHandler::UiAudit => {
                let (after_seq, limit) = super::console_ui::parse_audit_query(&query)?;
                let bytes = self.console_ui.audit_log(after_seq, limit).await?;
                return Ok(bytes_response(StatusCode::OK, json_ct, Bytes::from(bytes)));
            }
            AdminHandler::UiPlacementPreview => {
                let bytes = self
                    .console_ui
                    .preview_placement(body_bytes.to_vec())
                    .await?;
                return Ok(bytes_response(StatusCode::OK, json_ct, Bytes::from(bytes)));
            }
            AdminHandler::UiOpsPreview => {
                let bytes = self.dispatch_admin_op(&session, body_bytes, false).await?;
                return Ok(bytes_response(StatusCode::OK, json_ct, Bytes::from(bytes)));
            }
            AdminHandler::UiOpsExecute => {
                let bytes = self.dispatch_admin_op(&session, body_bytes, true).await?;
                return Ok(bytes_response(StatusCode::OK, json_ct, Bytes::from(bytes)));
            }
            AdminHandler::Autopilot => {
                let reply = self
                    .autopilot
                    .forward_route(
                        method == Method::GET,
                        method == Method::POST,
                        &path,
                        body_bytes,
                    )
                    .await?;
                return Ok(bytes_response(reply.status, reply.content_type, reply.body));
            }
            _ => {}
        }

        let val = self
            .dispatch_admin_json(route.handler, seg, &query, &body_bytes, &session)
            .await?;
        Ok(json_response(&val)?)
    }

    async fn resolve_branch_owner(
        &self,
        session: &ConsoleHttpAuth,
    ) -> ApiResult<contracts::branch::BranchOwner> {
        match &session.authz_principal {
            Some(principal) => contracts::branch::BranchOwner::try_from(principal),
            None => self
                .authority
                .checked_branch_owner(&session.cookie)
                .await
                .map(|(owner, _)| owner),
        }
        .map_err(|_| {
            UserApiError::Forbidden("invalid authenticated principal for branch authorization")
        })
    }

    async fn dispatch_admin_json(
        &self,
        handler: AdminHandler,
        seg: Option<&str>,
        query: &str,
        body: &[u8],
        session: &ConsoleHttpAuth,
    ) -> ApiResult<serde_json::Value> {
        use AdminHandler::*;
        match handler {
            OpsTelemetry
            | OpsDoctor
            | OpsPreflight
            | OpsQuotasList
            | OpsQuotasUpsert
            | OpsIlmList
            | OpsIlmUpsert
            | OpsBackupSchedulesList
            | OpsBackupSchedulesUpsert
            | OpsErasure
            | AuthConfigGet
            | AuthConfigPut
            | AuthOidcTest
            | AuthScimRotate
            | PlatformTablesList
            | PlatformTableInspect
            | TableHybridSearch
            | TableMultiVecSearch => Ok(self.handle_ops_route(handler, seg, query, body).await?),
            EventsOutbox | HooksList | HooksUpsert | HooksTest | HooksDelete | HooksDlqList
            | HooksDlqReplay => Ok(self
                .handle_events_hooks_route(handler, seg, query, body)
                .await?),
            BranchList
            | BranchCreate
            | BranchDiffGet
            | BranchDiffPost
            | BranchMerge
            | BranchDelete
            | BranchResolveAsOfGet
            | BranchResolveAsOfPost => {
                let owner = self.resolve_branch_owner(session).await?;
                Ok(self.handle_admin_branch_route(handler, query, body, owner)?)
            }
            AutoRagList | AutoRagUpsert | AutoRagDlqList | AutoRagDlqReplay | AutoRagDlqGet
            | AutoRagDelete | AutoRagGet => Ok(self
                .handle_admin_autorag_route(handler, seg, query, body, session)
                .await?),
            ShieldStatus => Ok(to_val(self.shield.status().await?)?),
            ShieldPolicyPut => {
                let update: ShieldPolicyUpdate = parse_json(body)?;
                Ok(to_val(self.shield.update_policy(update).await?)?)
            }
            ShieldWormSeal => {
                let req: SealWormRequest = parse_json(body)?;
                Ok(to_val(
                    self.shield.seal_worm(req, &session.principal).await?,
                )?)
            }
            ShieldWormRestore => {
                let req: RestoreWormRequest = parse_json(body)?;
                Ok(to_val(self.shield.restore_worm(req).await?)?)
            }
            ShieldQuarantine => {
                let req: QuarantineRequest = parse_json(body)?;
                Ok(to_val(
                    self.shield.quarantine(req, &session.principal).await?,
                )?)
            }
            ShieldUnquarantine => {
                let req: UnquarantineRequest = parse_json(body)?;
                Ok(to_val(self.shield.unquarantine(req).await?)?)
            }
            ProjectionList => {
                let params = super::codec::parse_query(query)?;
                let source_kind = super::codec::query_param(&params, "source_kind");
                let list = self.catalogs.projections.list_projections(source_kind)?;
                Ok(serde_json::json!({ "projections": list }))
            }
            ProjectionCreate => {
                let (req, _) = parse_create_projection_payload(body, &session.principal)?;
                Ok(to_val(self.catalogs.projections.create_projection(&req)?)?)
            }
            ProjectionDelete => {
                let projection_id = ProjectionId::parse(seg.ok_or(Error::NotFound)?)?;
                self.catalogs
                    .projections
                    .delete_projection(&DeleteProjectionReq {
                        projection_id: projection_id.clone(),
                    })?;
                Ok(serde_json::json!({ "deleted": true, "projection_id": projection_id }))
            }
            ShieldPolicyGet | Delegated | UiSnapshot | UiClusterSnapshot | UiPlacementPreview
            | UiAudit | UiOpsPreview | UiOpsExecute | EventsSse | Autopilot => {
                Err(Error::NotFound.into())
            }
        }
    }
}
