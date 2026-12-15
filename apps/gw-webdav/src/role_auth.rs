//! Role-First JWT / WebIdentity entry and `auth::authz::Authorizer` checks for `/dav/*`.

use crate::config::WebdavGatewayConfig;
use auth::{
    authz::AuthzRequest,
    http::{
        boxed_reply,
        front_door::{CsrfOriginGuard, FrontDoorTransport, ParsedAuthorization},
        is_dav_path, quarantine_denial,
        role_session::{CachedRoleSession, RoleSessionResolver},
        text_plain_response,
    },
    webdav::{Context as DavContext, Permissions, Reply as DavReply, Service as DavService},
};
use gateway_kit::security::SecuritySyncTracker;
use http::{StatusCode, header};
use hyper::{Request, body::Incoming};
use model::{Error, Result, time::now_ms};
use std::{net::IpAddr, sync::Arc};
use tokio::sync::Semaphore;

pub(crate) struct WebdavRoleGateway {
    roles: RoleSessionResolver<gateway_kit::http::IdVaultStsClient>,
    dav: Arc<dyn DavService>,
    origin_guard: CsrfOriginGuard,
    allow_insecure_loopback: bool,
    sync_tracker: Arc<SecuritySyncTracker>,
    pub(crate) plane: Arc<gateway_kit::PlaneIsolation>,
    transport_leases: Arc<Semaphore>,
}

impl WebdavRoleGateway {
    pub(crate) fn new(
        authority: Arc<auth::Authority>,
        dav: Arc<dyn DavService>,
        plane: Arc<gateway_kit::PlaneIsolation>,
        config: &WebdavGatewayConfig,
        sync_tracker: Arc<SecuritySyncTracker>,
        vault: gateway_kit::http::IdVaultStsClient,
    ) -> Result<Self> {
        let origin_guard = CsrfOriginGuard::new(&config.public_origin)
            .map_err(|_| Error::InvalidArgument("invalid webdav public_origin".into()))?;
        Ok(Self {
            roles: RoleSessionResolver::new(
                authority,
                config.authz.role_claim.clone(),
                "gw-webdav",
                vault,
            ),
            dav,
            origin_guard,
            allow_insecure_loopback: config.allow_insecure_loopback,
            sync_tracker,
            plane,
            // DavContext requires a transport lease. Only plane admission limits concurrency.
            transport_leases: Arc::new(Semaphore::new(Semaphore::MAX_PERMITS)),
        })
    }

    pub(crate) fn is_role_first_dav_request<B>(req: &Request<B>) -> bool {
        if !is_dav_path(req.uri().path()) {
            return false;
        }
        match ParsedAuthorization::from_headers(req.headers()) {
            Ok(Some(ParsedAuthorization::Bearer(_))) => true,
            Ok(Some(ParsedAuthorization::Basic(creds))) => {
                !(creds.username == "oidc" && creds.password.expose_secret().starts_with("dav1_"))
            }
            _ => false,
        }
    }

    pub(crate) async fn handle_role_dav(
        &self,
        request: Request<Incoming>,
        transport: FrontDoorTransport,
        pre: gateway_kit::PreAuthPermit,
    ) -> DavReply {
        match self.handle_role_dav_inner(request, transport, pre).await {
            Ok(resp) => resp,
            Err(err) => {
                let sync_stale = matches!(err, Error::Unauthorized)
                    && self.sync_tracker.is_stale_configured(now_ms());
                map_role_dav_error(&err, sync_stale)
            }
        }
    }

    async fn handle_role_dav_inner(
        &self,
        request: Request<Incoming>,
        transport: FrontDoorTransport,
        pre: gateway_kit::PreAuthPermit,
    ) -> Result<DavReply> {
        let transport = transport.require_https_or_loopback(self.allow_insecure_loopback)?;
        if self.sync_tracker.is_stale_configured(now_ms()) {
            return Err(Error::Unauthorized);
        }
        let headers = request.headers();
        self.origin_guard.verify_optional_origin(headers)?;
        let is_write = !matches!(
            request.method().as_str(),
            "GET" | "HEAD" | "OPTIONS" | "PROPFIND"
        );
        let session = self
            .roles
            .authenticate(headers, is_write)
            .await?
            .ok_or(Error::Unauthorized)?;

        let class = crate::plane::class(request.method().as_str());
        let freshness = if class == gateway_kit::PlaneClass::Control && is_write {
            gateway_kit::streaming::verify_role(self.roles.authority(), &session).await?;
            auth::VerificationFreshness::LiveControlPlane
        } else {
            auth::VerificationFreshness::CachedDataPlane
        };
        let permit = match pre.handoff(class) {
            Ok(permit) => permit,
            Err(err) => return Ok(crate::plane::throttle(err.retry_after_secs)),
        };
        let owner = session.principal_id.clone();
        let permissions = Arc::new(RoleWebdavPermissions {
            freshness,
            authority: Arc::clone(self.roles.authority()),
            session,
            source_ip: transport.source_ip,
            secure_transport: transport.secure_transport,
        });
        let origin = self.origin_guard.public_origin().to_owned();
        let reply = self
            .dav
            .handle(
                request,
                DavContext {
                    owner,
                    origin,
                    permissions,
                    admission: self
                        .transport_leases
                        .clone()
                        .try_acquire_owned()
                        .map_err(|_| Error::ResourceExhausted("DAV transport closed".into()))?,
                },
            )
            .await;
        crate::plane::stream(reply, permit)
    }
}

struct RoleWebdavPermissions {
    freshness: auth::VerificationFreshness,
    authority: Arc<auth::Authority>,
    session: Arc<CachedRoleSession>,
    source_ip: Option<IpAddr>,
    secure_transport: Option<bool>,
}

impl Permissions for RoleWebdavPermissions {
    fn allows(&self, share: &str, path: &str, action: &str) -> bool {
        let iam_action = map_webdav_action(action);
        let resource = webdav_resource_arn(share, path, false);
        let mut req = AuthzRequest::new(iam_action, &resource);
        req.source_ip = self.source_ip;
        req.secure_transport = self.secure_transport;
        self.authority
            .authorizer()
            .authorize_with_freshness(&self.session.principal, &req, self.freshness)
            .is_ok_and(|d| d.is_allow())
    }

    fn subtree(&self, share: &str, path: &str, actions: &[&str]) -> bool {
        let clean = path.trim_matches('/');
        let folder_arn = webdav_resource_arn(share, clean, false);
        let deep_arn = webdav_resource_arn(share, clean, true);
        actions.iter().all(|action| {
            let iam_action = map_webdav_action(action);
            let mut r1 = AuthzRequest::new(iam_action, &folder_arn);
            r1.source_ip = self.source_ip;
            r1.secure_transport = self.secure_transport;
            let mut r2 = AuthzRequest::new(iam_action, &deep_arn);
            r2.source_ip = self.source_ip;
            r2.secure_transport = self.secure_transport;
            self.authority
                .authorizer()
                .authorize_with_freshness(&self.session.principal, &r1, self.freshness)
                .is_ok_and(|d| d.is_allow())
                && self
                    .authority
                    .authorizer()
                    .authorize_with_freshness(&self.session.principal, &r2, self.freshness)
                    .is_ok_and(|d| d.is_allow())
        })
    }
}

fn map_webdav_action(action: &str) -> &'static str {
    match action {
        "share" | "get" => "webdav:Read",
        "list" => "webdav:List",
        "put" | "mkdir" => "webdav:Write",
        "delete" => "webdav:Delete",
        "lock" => "webdav:Lock",
        _ => "webdav:Read",
    }
}

fn webdav_resource_arn(share: &str, path: &str, wildcard_child: bool) -> String {
    let clean = path.trim_matches('/');
    match (clean.is_empty(), wildcard_child) {
        (true, false) => format!("arn:gamja:webdav:::share/{share}"),
        (true, true) => format!("arn:gamja:webdav:::share/{share}/*"),
        (false, false) => format!("arn:gamja:webdav:::share/{share}/{clean}"),
        (false, true) => format!("arn:gamja:webdav:::share/{share}/{clean}/*"),
    }
}

fn map_role_dav_error(err: &Error, sync_stale: bool) -> DavReply {
    if matches!(err, Error::Unauthorized) {
        if sync_stale {
            return boxed_text(
                StatusCode::FORBIDDEN.as_u16(),
                "WebDAV security state synchronization is stale",
            );
        }
        let mut r = boxed_text(StatusCode::UNAUTHORIZED.as_u16(), "WebDAV request denied");
        r.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            header::HeaderValue::from_static(
                "Basic realm=\"Gamja WebDAV (OIDC token)\", charset=\"UTF-8\"",
            ),
        );
        return r;
    }
    if let Some((status, message)) = quarantine_denial(err) {
        return boxed_text(status, message);
    }
    boxed_text(err.http_status(), "WebDAV request denied")
}

fn boxed_text(status: u16, body: &'static str) -> DavReply {
    boxed_reply(text_plain_response(status, body))
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;

    async fn read_body(reply: DavReply) -> String {
        let bytes = reply
            .into_body()
            .collect()
            .await
            .expect("collect reply body")
            .to_bytes();
        String::from_utf8(bytes.to_vec()).expect("utf8 reply body")
    }

    #[tokio::test]
    async fn maps_typed_quarantine_error_via_canonical_denial_mapper() {
        let reply = map_role_dav_error(&contracts::QuarantineSet::denied_error(), false);
        assert_eq!(reply.status(), StatusCode::FORBIDDEN);
        assert!(reply.headers().get(header::WWW_AUTHENTICATE).is_none());
        assert_eq!(read_body(reply).await, contracts::QUARANTINED_MSG);
    }

    #[tokio::test]
    async fn does_not_misclassify_non_quarantine_error_mentioning_quarantined() {
        let conflict = Error::Conflict("path contains quarantined prefix".into());
        let reply = map_role_dav_error(&conflict, false);
        assert_eq!(reply.status(), StatusCode::CONFLICT);
        assert!(reply.headers().get(header::WWW_AUTHENTICATE).is_none());
        assert_eq!(read_body(reply).await, "WebDAV request denied");

        let invalid = Error::InvalidArgument("quarantined header value".into());
        let reply = map_role_dav_error(&invalid, false);
        assert_eq!(reply.status(), StatusCode::BAD_REQUEST);
        assert!(reply.headers().get(header::WWW_AUTHENTICATE).is_none());
        assert_eq!(read_body(reply).await, "WebDAV request denied");

        let backend = Error::backend_message("backend quarantined shard");
        let reply = map_role_dav_error(&backend, false);
        assert_eq!(reply.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(reply.headers().get(header::WWW_AUTHENTICATE).is_none());
        assert_eq!(read_body(reply).await, "WebDAV request denied");
    }

    #[tokio::test]
    async fn preserves_unauthorized_challenge_and_stale_sync_denial() {
        let fresh = map_role_dav_error(&Error::Unauthorized, false);
        assert_eq!(fresh.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            fresh
                .headers()
                .get(header::WWW_AUTHENTICATE)
                .and_then(|v| v.to_str().ok()),
            Some("Basic realm=\"Gamja WebDAV (OIDC token)\", charset=\"UTF-8\"")
        );
        assert_eq!(read_body(fresh).await, "WebDAV request denied");

        let stale = map_role_dav_error(&Error::Unauthorized, true);
        assert_eq!(stale.status(), StatusCode::FORBIDDEN);
        assert!(stale.headers().get(header::WWW_AUTHENTICATE).is_none());
        assert_eq!(
            read_body(stale).await,
            "WebDAV security state synchronization is stale"
        );
    }

    #[tokio::test]
    async fn preserves_non_quarantine_error_status_mapping() {
        let not_found = map_role_dav_error(&Error::NotFound, false);
        assert_eq!(not_found.status(), StatusCode::NOT_FOUND);
        assert!(not_found.headers().get(header::WWW_AUTHENTICATE).is_none());
        assert_eq!(read_body(not_found).await, "WebDAV request denied");

        let exhausted = map_role_dav_error(&Error::ResourceExhausted("limit reached".into()), true);
        assert_eq!(
            exhausted.status(),
            StatusCode::from_u16(Error::ResourceExhausted("limit reached".into()).http_status())
                .unwrap()
        );
        assert!(exhausted.headers().get(header::WWW_AUTHENTICATE).is_none());
        assert_eq!(read_body(exhausted).await, "WebDAV request denied");
    }
}
