//! Dual-boundary HTTP/2 + mTLS control plane (`:8088`) for `gamja-gw-kvstore`.
//!
//! Serves both:
//! - Gamja native JSON management API (`/v1/kvstore/clusters[/{id}]`)
//! - AWS ElastiCache compatibility API (`POST /` AWS Query XML or `X-Amz-Target` JSON)
//!
//! Both boundaries authenticate via `GatewaySigV4Authorizer` (`"kvstore"` + `"elasticache"`)
//! or Bearer OIDC JWT (native API), authorize canonical `kvstore:*` IAM actions against
//! `arn:gamja:kvstore:<region>:<ns>:cluster:<id>`, and delegate to `KvstoreControlStore`.
//! Catalog endpoints advertise the configured shared Edge RESP endpoint. RESP
//! sessions are namespace-scoped until per-cluster binding lands (#1452).

pub mod elasticache;
pub(crate) mod elasticache_wire;
pub mod native;

use crate::kvstore::executor::{ExecutorError, PlaneExecutors};
use auth::{
    authz::AuthzRequest,
    http::{front_door::FrontDoorTransport, role_session::RoleLookup},
    sigv4::SigV4Request,
};
use bytes::Bytes;
use contracts::{authz::Principal, controller::PeerRole};
use gateway_kit::{
    http::{
        BodyByteBudget, BodyCollectError, ClusterTlsSlot, HttpServerConfig, collect_budgeted_body,
        parse_content_length, request_id, serve_api_http, verified_peer, with_request_id_span,
    },
    plane::{PlaneClass, PlaneIsolation, PlanePermit, PreAuthPermit},
    security::SecuritySyncTracker,
    sigv4::{
        GatewaySigV4Authorizer, GatewaySigV4Error, QuarantineMode, SigV4AuthzInput,
        VerificationFreshness, VerifiedSigV4Session,
    },
};
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::Full;
use hyper::body::Incoming;
use kvstore::{
    ClusterPage, CreateClusterInput, KvstoreClusterRecord, KvstoreControlStore, ModifyClusterInput,
    control::{ClusterIdentity, CreateClusterPayload, PatchClusterPayload},
};
use model::{Result, time::now_ms};
use std::collections::BTreeMap;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{net::TcpListener, sync::watch};

const ALLOWED_SIGV4_SERVICES: &[&str] = &["kvstore", "elasticache"];
const MAX_CONTROL_BODY_BYTES: usize = 256 * 1024;
const MAX_INFLIGHT_BODY_BYTES: usize = 4 * 1024 * 1024;
const BODY_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Map mutating control-plane operations to live `consistent_read: true` verification
/// (`VerificationFreshness::LiveControlPlane`) and read-only lookups to cached verification.
pub(crate) const fn freshness_for_mutation(is_write: bool) -> VerificationFreshness {
    if is_write {
        VerificationFreshness::LiveControlPlane
    } else {
        VerificationFreshness::CachedDataPlane
    }
}

/// Configuration parameters for [`ControlApiApp`].
pub struct ControlApiConfig {
    pub pool: transport::AgentPool,
    pub region: String,
    pub role_claim: String,
    pub max_clock_skew_secs: u64,
    pub default_tls_enabled: bool,
}

/// Authenticated caller for control-plane requests.
pub(crate) enum ControlCaller {
    SigV4(Box<VerifiedSigV4Session>),
    Bearer(Box<Principal>),
}

impl ControlCaller {
    pub(crate) fn namespace(&self) -> &str {
        match self {
            Self::SigV4(session) => session.namespace(),
            Self::Bearer(principal) => principal.namespace(),
        }
    }
}

/// Borrowed per-request HTTP envelope passed to protocol adapters and auth helpers.
pub(crate) struct ControlHttpRequest<'a> {
    pub method: &'a Method,
    pub path: &'a str,
    pub query: &'a str,
    pub headers: &'a HeaderMap,
    pub body: &'a [u8],
    pub transport: FrontDoorTransport,
    pub req_id: &'a str,
}

pub(crate) const AUTHZ_BACKEND_ERROR_MSG: &str = "KVStore authorization temporarily unavailable";

/// Typed auth/authz error normalized by both native and ElastiCache adapters.
#[derive(Debug)]
pub(crate) enum ControlAuthError {
    Unauthenticated(String),
    AccessDenied(String),
    Unavailable(String),
    Backend(String),
}

/// Typed control-plane operation shared by native JSON and ElastiCache wire adapters.
pub(crate) enum ControlOp {
    Create(CreateClusterPayload, Option<u16>),
    List(&'static str, Option<usize>, Option<String>),
    Get(String),
    Snapshot(String),
    Modify(String, PatchClusterPayload, Option<u16>),
    Delete(String),
    AddTags(String, BTreeMap<String, String>),
    RemoveTags(String, Vec<String>),
    ListTags(String),
}

/// Typed result returned by [`ControlApiApp::authorize_and_run`].
pub(crate) enum ControlOutput {
    Cluster(KvstoreClusterRecord),
    OptionalCluster(Option<KvstoreClusterRecord>),
    Snapshot(Option<(KvstoreClusterRecord, Option<ClusterIdentity>)>),
    Page(ClusterPage),
    Tags(BTreeMap<String, String>),
}

impl ControlOp {
    pub(crate) const fn is_write(&self) -> bool {
        !matches!(
            self,
            Self::List(..) | Self::Get(_) | Self::Snapshot(_) | Self::ListTags(_)
        )
    }

    pub(crate) fn authz_target(&self) -> (&'static str, &str) {
        use contracts::iam_actions::kvstore as a;
        match self {
            Self::Create(p, _) => (a::CREATE_CLUSTER, &p.cluster_id),
            Self::List(action, ..) => (action, "*"),
            Self::Get(id) | Self::Snapshot(id) => (a::DESCRIBE_CLUSTERS, id),
            Self::Modify(id, ..) => (a::MODIFY_CLUSTER, id),
            Self::Delete(id) => (a::DELETE_CLUSTER, id),
            Self::AddTags(id, _) => (a::TAG_RESOURCE, id),
            Self::RemoveTags(id, _) => (a::UNTAG_RESOURCE, id),
            Self::ListTags(id) => (a::LIST_TAGS, id),
        }
    }

    fn run(
        self,
        store: &KvstoreControlStore,
        namespace: String,
        default_tls: bool,
    ) -> model::Result<ControlOutput> {
        let check_port = |port: Option<u16>| {
            if port.is_some_and(|p| p != store.endpoint_port()) {
                Err(model::Error::InvalidArgument(
                    "Port must match the configured shared RESP endpoint".into(),
                ))
            } else {
                Ok(())
            }
        };
        match self {
            Self::Create(p, port) => {
                check_port(port)?;
                store
                    .create_cluster(CreateClusterInput {
                        namespace,
                        cluster_id: p.cluster_id,
                        engine: p.engine,
                        tls_enabled: p.tls_enabled.unwrap_or(default_tls),
                        tags: p.tags,
                    })
                    .map(ControlOutput::Cluster)
            }
            Self::List(_, limit, next_token) => store
                .list_clusters(&namespace, limit, next_token.as_deref())
                .map(ControlOutput::Page),
            Self::Get(id) => store
                .get_cluster(&namespace, &id)
                .map(ControlOutput::OptionalCluster),
            Self::Snapshot(id) => store
                .cluster_snapshot(&namespace, &id)
                .map(ControlOutput::Snapshot),
            Self::Modify(cluster_id, p, port) => {
                check_port(port)?;
                store
                    .modify_cluster(ModifyClusterInput {
                        namespace,
                        cluster_id,
                        tls_enabled: p.tls_enabled,
                        tags: p.tags,
                    })
                    .map(ControlOutput::Cluster)
            }
            Self::Delete(id) => store
                .delete_cluster(&namespace, &id)
                .map(ControlOutput::Cluster),
            Self::AddTags(id, tags) => store
                .add_tags(&namespace, &id, tags)
                .map(ControlOutput::Tags),
            Self::RemoveTags(id, keys) => store
                .remove_tags(&namespace, &id, &keys)
                .map(ControlOutput::Tags),
            Self::ListTags(id) => store.list_tags(&namespace, &id).map(ControlOutput::Tags),
        }
    }
}

/// Unified control-plane operation error across native JSON and ElastiCache wire adapters.
pub(crate) enum ControlOpError {
    Auth(ControlAuthError),
    Store(model::Error),
    WorkerFailed,
}

impl ControlOpError {
    pub(crate) fn into_parts(self, aws: bool) -> (StatusCode, &'static str, String) {
        let internal = if aws {
            "InternalFailure"
        } else {
            "InternalError"
        };
        match self {
            Self::WorkerFailed => (
                StatusCode::INTERNAL_SERVER_ERROR,
                internal,
                "control store worker failed".into(),
            ),
            Self::Auth(ControlAuthError::Unauthenticated(msg)) if !aws => {
                (StatusCode::UNAUTHORIZED, "Unauthorized", msg)
            }
            Self::Auth(
                ControlAuthError::Unauthenticated(msg) | ControlAuthError::AccessDenied(msg),
            ) => (
                StatusCode::FORBIDDEN,
                if aws {
                    "AccessDeniedException"
                } else {
                    "AccessDenied"
                },
                msg,
            ),
            Self::Auth(ControlAuthError::Unavailable(msg)) => {
                (StatusCode::SERVICE_UNAVAILABLE, "ServiceUnavailable", msg)
            }
            Self::Auth(ControlAuthError::Backend(msg)) => {
                model::log::error(
                    "gw-kvstore",
                    "authorization backend failure",
                    &[model::log::Field::str("error", &msg)],
                );
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    internal,
                    AUTHZ_BACKEND_ERROR_MSG.into(),
                )
            }
            Self::Store(err) => match err.kind() {
                model::ErrorKind::InvalidArgument => (
                    StatusCode::BAD_REQUEST,
                    if aws {
                        "InvalidParameterValueException"
                    } else {
                        "InvalidArgument"
                    },
                    err.to_string(),
                ),
                model::ErrorKind::Conflict if aws => (
                    StatusCode::BAD_REQUEST,
                    "CacheClusterAlreadyExistsFault",
                    "CacheCluster already exists".into(),
                ),
                model::ErrorKind::Conflict => (
                    StatusCode::CONFLICT,
                    "AlreadyExists",
                    "KVStore cluster already exists".into(),
                ),
                model::ErrorKind::NotFound => (
                    StatusCode::NOT_FOUND,
                    if aws {
                        "CacheClusterNotFoundFault"
                    } else {
                        "NotFound"
                    },
                    if aws {
                        "CacheCluster not found"
                    } else {
                        "KVStore cluster not found"
                    }
                    .into(),
                ),
                model::ErrorKind::ResourceExhausted => (
                    StatusCode::TOO_MANY_REQUESTS,
                    if aws {
                        "ThrottlingException"
                    } else {
                        "Throttling"
                    },
                    err.to_string(),
                ),
                _ => (StatusCode::INTERNAL_SERVER_ERROR, internal, err.to_string()),
            },
        }
    }
}

/// Shared stateless HTTP/2 + mTLS control-plane application.
pub struct ControlApiApp {
    pub(crate) store: Arc<KvstoreControlStore>,
    pub(crate) sigv4: GatewaySigV4Authorizer,
    pub(crate) authority: Arc<auth::Authority>,
    roles: RoleLookup,
    sync_tracker: Arc<SecuritySyncTracker>,
    pub(crate) region: String,
    pub(crate) default_tls_enabled: bool,
    plane: Arc<PlaneIsolation>,
    executors: Arc<PlaneExecutors>,
    body_budget: Arc<BodyByteBudget>,
}

impl ControlApiApp {
    pub fn new(
        store: Arc<KvstoreControlStore>,
        authority: Arc<auth::Authority>,
        sync_tracker: Arc<SecuritySyncTracker>,
        plane: Arc<PlaneIsolation>,
        executors: Arc<PlaneExecutors>,
        cfg: ControlApiConfig,
    ) -> Arc<Self> {
        let mut sigv4 = GatewaySigV4Authorizer::new(
            cfg.region.clone(),
            ALLOWED_SIGV4_SERVICES,
            cfg.max_clock_skew_secs,
            Some(Arc::clone(&authority)),
        )
        .with_sync_tracker(Arc::clone(&sync_tracker));
        sigv4.stack_pool = Some(cfg.pool);
        let roles = RoleLookup::new(Arc::clone(&authority), cfg.role_claim);
        Arc::new(Self {
            store,
            sigv4,
            authority,
            roles,
            sync_tracker,
            region: cfg.region,
            default_tls_enabled: cfg.default_tls_enabled,
            plane,
            executors,
            body_budget: Arc::new(BodyByteBudget::new(MAX_INFLIGHT_BODY_BYTES)),
        })
    }

    /// Execute a blocking Control-Plane store operation on the dedicated Control executor
    /// while keeping `permit` owned by the worker closure until the operation finishes.
    pub(crate) async fn run_control_store<T, F>(
        &self,
        permit: PlanePermit,
        f: F,
    ) -> std::result::Result<(model::Result<T>, PlanePermit), ExecutorError>
    where
        T: Send + 'static,
        F: FnOnce() -> model::Result<T> + Send + 'static,
    {
        self.executors
            .run_with_permit(PlaneClass::Control, permit, f)
            .await
    }

    pub async fn handle_http(
        self: Arc<Self>,
        req: Request<Incoming>,
        peer: Option<SocketAddr>,
    ) -> Response<Full<Bytes>> {
        let (parts, body) = req.into_parts();
        let Ok(req_id_val) = request_id(&parts) else {
            return gateway_kit::http::request_id_unavailable_response();
        };
        let req_id = req_id_val.to_string();
        with_request_id_span(req_id_val, async move {
            let peer_ip = peer.map(|addr| addr.ip());
            let principal = verified_peer(&parts.extensions).cloned();
            let transport =
                self.sigv4
                    .resolve_edge_transport(peer_ip, principal.as_ref(), &parts.headers);

            let path = parts.uri.path();
            let preauth = match self.plane.try_acquire_preauth() {
                Ok(permit) => permit,
                Err(rej) => {
                    return crate::kvstore::plane::http_preauth_rejection_response(
                        path,
                        &parts.method,
                        &parts.headers,
                        rej,
                        &req_id,
                    );
                }
            };

            let declared_len = parse_content_length(&parts.headers);
            let budgeted = match collect_budgeted_body(
                body,
                declared_len,
                MAX_CONTROL_BODY_BYTES,
                &self.body_budget,
                BODY_READ_TIMEOUT,
            )
            .await
            {
                Ok(b) => b,
                Err(err) => return map_body_collect_err(err, &req_id),
            };

            let req_ctx = ControlHttpRequest {
                method: &parts.method,
                path,
                query: parts.uri.query().unwrap_or(""),
                headers: &parts.headers,
                body: budgeted.as_ref(),
                transport,
                req_id: &req_id,
            };
            if parts
                .headers
                .contains_key(contracts::headers::STACK_MUTATION)
            {
                return native::signed_cluster(&self, &req_ctx, preauth).await;
            }
            if path == "/v1/kvstore/clusters" || path.starts_with("/v1/kvstore/clusters/") {
                return native::handle_native(Arc::clone(&self), &req_ctx, preauth).await;
            }

            if path == "/" && parts.method == Method::POST {
                return elasticache::handle_elasticache(Arc::clone(&self), &req_ctx, preauth).await;
            }

            native::json_error(
                StatusCode::NOT_FOUND,
                "NotFound",
                "unknown control plane route",
                &req_id,
            )
        })
        .await
    }

    /// Authenticate via SigV4 (`kvstore` / `elasticache`), or Bearer JWT when `allow_bearer` is true.
    /// Returns `preauth` so callers can hand off to `PlaneClass::Control` only after auth completes.
    pub(crate) async fn authenticate(
        &self,
        req: &ControlHttpRequest<'_>,
        is_write: bool,
        allow_bearer: bool,
        freshness: VerificationFreshness,
        preauth: PreAuthPermit,
    ) -> std::result::Result<(ControlCaller, PreAuthPermit), ControlAuthError> {
        let Some(auth_val) = req
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
        else {
            return Err(ControlAuthError::Unauthenticated(
                "missing Authorization header".into(),
            ));
        };

        if allow_bearer
            && let Some(jwt) = auth_val
                .strip_prefix("Bearer ")
                .or_else(|| auth_val.strip_prefix("bearer "))
        {
            return self
                .authenticate_bearer(jwt.trim(), is_write, freshness, preauth)
                .await;
        }

        let session = self
            .sigv4
            .verify_session_at_with_freshness(
                SigV4Request {
                    method: req.method.as_str(),
                    path: req.path,
                    query: req.query,
                    headers: req.headers,
                    body: req.body,
                },
                QuarantineMode::WriteOrConfiguredReads { is_write },
                model::time::now_secs(),
                freshness,
            )
            .await
            .map_err(map_sigv4_err)?;
        Ok((ControlCaller::SigV4(Box::new(session)), preauth))
    }

    async fn authenticate_bearer(
        &self,
        jwt: &str,
        is_write: bool,
        freshness: VerificationFreshness,
        mut preauth: PreAuthPermit,
    ) -> std::result::Result<(ControlCaller, PreAuthPermit), ControlAuthError> {
        if self.sync_tracker.is_stale_configured(now_ms()) {
            return Err(ControlAuthError::Unavailable(
                "security state synchronization is stale".into(),
            ));
        }
        if jwt.is_empty() {
            return Err(ControlAuthError::Unauthenticated(
                "empty bearer token".into(),
            ));
        }
        let role_arn = self
            .roles
            .resolve_authz_role_arn(None, jwt)
            .await
            .map_err(|e| ControlAuthError::Unauthenticated(e.to_string()))?
            .ok_or_else(|| {
                ControlAuthError::Unauthenticated("unrecognized JWT role binding".into())
            })?;
        let principal = self
            .authority
            .verify_web_identity_principal(&role_arn, jwt, "gw-kvstore")
            .await
            .map_err(|_| ControlAuthError::Unauthenticated("invalid OIDC bearer token".into()))?;
        if is_write || self.authority.quarantine_blocks_reads() {
            match freshness {
                VerificationFreshness::CachedDataPlane => {
                    self.authority
                        .check_write_allowed(principal.arn(), principal.sub())
                        .map_err(|e| ControlAuthError::AccessDenied(e.to_string()))?;
                }
                VerificationFreshness::LiveControlPlane => {
                    let authority = Arc::clone(&self.authority);
                    let mut keys = principal.quarantine_keys();
                    keys.push(principal.arn().to_owned());
                    if let Some(sub) = principal.sub() {
                        keys.push(sub.to_owned());
                    }
                    let now_secs = model::time::now_secs();
                    let (quarantined_res, returned_preauth) = self
                        .executors
                        .run_with_permit(PlaneClass::Control, preauth, move || {
                            let refs: Vec<&str> = keys.iter().map(String::as_str).collect();
                            authority.check_quarantine_live(&refs, now_secs)
                        })
                        .await
                        .map_err(|_| {
                            ControlAuthError::Backend("live quarantine check worker failed".into())
                        })?;
                    preauth = returned_preauth;
                    let quarantined =
                        quarantined_res.map_err(|e| ControlAuthError::Backend(e.to_string()))?;
                    if quarantined {
                        return Err(ControlAuthError::AccessDenied(
                            contracts::QUARANTINED_MSG.into(),
                        ));
                    }
                }
            }
        }
        Ok((ControlCaller::Bearer(Box::new(principal)), preauth))
    }

    /// Authorize canonical `kvstore:*` IAM action against `resource_arn`, retaining `permit`
    /// inside the blocking execution until authorization actually finishes.
    pub(crate) async fn authorize(
        self: &Arc<Self>,
        caller: ControlCaller,
        action: &str,
        resource_arn: String,
        transport: FrontDoorTransport,
        freshness: VerificationFreshness,
        permit: PlanePermit,
    ) -> std::result::Result<PlanePermit, ControlAuthError> {
        let request_id = model::log::current_request_id()
            .and_then(|raw| contracts::RequestId::parse_strict(&raw).ok());
        match caller {
            ControlCaller::SigV4(session) => {
                let app = Arc::clone(self);
                let action_owned = action.to_owned();
                let (res, permit) = tokio::spawn(async move {
                    let res = app
                        .sigv4
                        .authorize_session_with_freshness(
                            &session,
                            SigV4AuthzInput {
                                action: action_owned,
                                resource_arn,
                                transport,
                                deny_message: "IAM policy denies requested KVStore operation",
                                request_id,
                                ..Default::default()
                            },
                            freshness,
                        )
                        .await;
                    (res, permit)
                })
                .await
                .map_err(|_| ControlAuthError::Backend("authorization worker failed".into()))?;
                res.map_err(map_sigv4_err)?;
                Ok(permit)
            }
            ControlCaller::Bearer(principal) => {
                let authorizer = Arc::clone(self.authority.authorizer());
                let principal = *principal;
                let action = action.to_owned();
                let (decision_res, permit) = self
                    .executors
                    .run_with_permit(PlaneClass::Control, permit, move || {
                        let eval = || {
                            let mut req = AuthzRequest::new(&action, &resource_arn);
                            req.source_ip = transport.source_ip;
                            req.secure_transport = transport.secure_transport;
                            req.request_id = request_id;
                            authorizer.authorize_with_freshness(&principal, &req, freshness)
                        };
                        gateway_kit::with_blocking_request_id(request_id, eval)
                    })
                    .await
                    .map_err(|_| ControlAuthError::Backend("authorization worker failed".into()))?;
                let decision =
                    decision_res.map_err(|e| ControlAuthError::Backend(e.to_string()))?;
                if decision.is_allow() {
                    Ok(permit)
                } else {
                    Err(ControlAuthError::AccessDenied(
                        "IAM policy denies requested KVStore operation".into(),
                    ))
                }
            }
        }
    }

    /// Authorize `op` on `arn:gamja:kvstore:<region>:<ns>:cluster:<resource>` and execute it
    /// against the control store under `cp_permit`.
    pub(crate) async fn authorize_and_run(
        self: &Arc<Self>,
        caller: ControlCaller,
        op: ControlOp,
        transport: FrontDoorTransport,
        cp_permit: PlanePermit,
    ) -> std::result::Result<ControlOutput, ControlOpError> {
        let ns = caller.namespace().to_owned();
        let (action, resource) = op.authz_target();
        let arn =
            contracts::authz::Arn::kvstore_cluster(&self.region, &ns, resource).to_gamja_arn();
        let freshness = freshness_for_mutation(op.is_write());
        let cp_permit = self
            .authorize(caller, action, arn, transport, freshness, cp_permit)
            .await
            .map_err(ControlOpError::Auth)?;
        let store = Arc::clone(&self.store);
        let default_tls = self.default_tls_enabled;
        let (res, _cp_permit) = self
            .run_control_store(cp_permit, move || op.run(&store, ns, default_tls))
            .await
            .map_err(|_| ControlOpError::WorkerFailed)?;
        res.map_err(ControlOpError::Store)
    }
}

/// Serve `:8088` HTTP/2 + HTTP/1.1 cluster mTLS control plane (`PeerRole::Edge` allowlist).
pub async fn serve_control_api(
    listener: TcpListener,
    tls: Option<ClusterTlsSlot>,
    app: Arc<ControlApiApp>,
    max_connections: usize,
    header_timeout: Duration,
    drain_timeout: Duration,
    stopping: watch::Receiver<bool>,
) -> Result<()> {
    serve_api_http(
        listener,
        tls,
        HttpServerConfig::api(max_connections, header_timeout, drain_timeout)
            .with_allowed_roles([PeerRole::Edge]),
        stopping,
        move |req, peer| {
            let app = Arc::clone(&app);
            async move { app.handle_http(req, peer).await }
        },
    )
    .await
}

fn map_sigv4_err(err: GatewaySigV4Error) -> ControlAuthError {
    match err {
        GatewaySigV4Error::StaleSecuritySync => {
            ControlAuthError::Unavailable("security state synchronization is stale".into())
        }
        GatewaySigV4Error::NoAuthority => {
            ControlAuthError::Unavailable("authentication authority unavailable".into())
        }
        GatewaySigV4Error::SigV4(e) => ControlAuthError::Unauthenticated(e.to_string()),
        GatewaySigV4Error::InvalidHeader(msg) => ControlAuthError::Unauthenticated(msg.into()),
        GatewaySigV4Error::UnknownAccessKey => {
            ControlAuthError::Unauthenticated("unknown access key".into())
        }
        GatewaySigV4Error::TokenExpired => {
            ControlAuthError::Unauthenticated("security token expired".into())
        }
        GatewaySigV4Error::InvalidSecurityToken => {
            ControlAuthError::Unauthenticated("invalid security token".into())
        }
        GatewaySigV4Error::Quarantined => {
            ControlAuthError::AccessDenied(contracts::QUARANTINED_MSG.into())
        }
        GatewaySigV4Error::AccessDenied(msg) => ControlAuthError::AccessDenied(msg),
        GatewaySigV4Error::Backend(msg) => ControlAuthError::Backend(msg),
    }
}

fn map_body_collect_err(err: BodyCollectError, req_id: &str) -> Response<Full<Bytes>> {
    match err {
        BodyCollectError::BudgetExhausted => native::json_error(
            StatusCode::TOO_MANY_REQUESTS,
            "ServiceUnavailable",
            "in-flight body memory budget exhausted",
            req_id,
        ),
        BodyCollectError::Read(read_err) => {
            let status =
                StatusCode::from_u16(read_err.request_status()).unwrap_or(StatusCode::BAD_REQUEST);
            let code = match status {
                StatusCode::PAYLOAD_TOO_LARGE => "PayloadTooLarge",
                StatusCode::REQUEST_TIMEOUT => "RequestTimeout",
                _ => "InvalidRequest",
            };
            native::json_error(status, code, &read_err.to_string(), req_id)
        }
    }
}

pub(crate) fn build_response(
    status: StatusCode,
    content_type: &'static str,
    body: Vec<u8>,
    req_id: &str,
) -> Response<Full<Bytes>> {
    let mut resp = Response::new(Full::new(Bytes::from(body)));
    *resp.status_mut() = status;
    resp.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    if let Ok(v) = HeaderValue::from_str(req_id) {
        resp.headers_mut().insert("x-amzn-requestid", v);
    }
    resp
}
