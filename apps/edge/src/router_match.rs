use contracts::public_api::{STS_PATH, ServiceId};
use contracts::table::denial::validate_request_id;
use std::borrow::Cow;

use super::{RequestMeta, RouteTarget, RouterConfig, UpstreamService};

pub(super) fn route_data_by_host(
    cfg: &RouterConfig,
    host: Option<&str>,
    req: &RequestMeta<'_>,
    signals: &RoutingSignals<'_>,
) -> Option<RouteTarget> {
    let h = host?;
    if host_matches(Some(h), cfg.console_host.as_deref()) {
        if req.path == "/" && signals.unsigned {
            return Some(RouteTarget::Redirect {
                status: 302,
                location: "/console/",
            });
        }
        return Some(RouteTarget::Proxy(UpstreamService::ConsoleUser));
    }
    if is_s3_host(cfg, Some(h)) {
        return Some(RouteTarget::Proxy(UpstreamService::GwS3));
    }
    if host_matches(Some(h), cfg.registry_host.as_deref()) {
        return Some(RouteTarget::Proxy(UpstreamService::GwRegistry));
    }
    if host_matches(Some(h), cfg.webdav_host.as_deref()) {
        // gw-webdav serves only `/dav`; gamja-id owns the auth front door at the same public URLs.
        if is_user_auth_front_door_path(req.path) {
            return Some(RouteTarget::Proxy(UpstreamService::IdVault));
        }
        return Some(RouteTarget::Proxy(UpstreamService::GwWebdav));
    }
    if host_matches(Some(h), cfg.table_host.as_deref()) {
        return Some(RouteTarget::Proxy(UpstreamService::GwTable));
    }
    if host_matches(Some(h), cfg.sqs_host.as_deref()) {
        return Some(RouteTarget::Proxy(UpstreamService::GwSqs));
    }
    if host_matches(Some(h), cfg.function_host.as_deref()) {
        return Some(RouteTarget::Proxy(UpstreamService::GwFunction));
    }
    if host_matches(Some(h), cfg.rdb_data_host.as_deref()) {
        return Some(RouteTarget::Proxy(UpstreamService::GwRdb));
    }
    if host_matches(Some(h), cfg.id_vault_host.as_deref()) {
        return Some(RouteTarget::Proxy(UpstreamService::IdVault));
    }

    // On the unified origin, denial API paths can also be path-style S3 objects.
    // Dispatch cookie-bearing GETs for the denial endpoints to Console for session
    // verification, preserving the usual Authorization, presign, and X-Amz-Target routing.
    if cfg.console_host.is_none()
        && req.console_session_present
        && req.method.eq_ignore_ascii_case("GET")
        && is_access_denial_path(req.path)
        && req.authorization.is_none()
        && req.amz_target.and_then(route_amz_target).is_none()
        && !signals.presign_marker
    {
        return Some(RouteTarget::Proxy(UpstreamService::ConsoleUser));
    }
    None
}

/// The dedicated S3 host or one of its virtual-hosted-style bucket subdomains.
pub(super) fn is_s3_host(cfg: &RouterConfig, host: Option<&str>) -> bool {
    let (Some(h), Some(s3_host)) = (host, cfg.s3_host.as_deref().map(strip_host_port)) else {
        return false;
    };
    !s3_host.is_empty() && (h.eq_ignore_ascii_case(s3_host) || is_subdomain_of(h, s3_host))
}

pub(super) fn route_amz_target(target: &str) -> Option<UpstreamService> {
    ServiceId::from_amz_target(target).and_then(service_upstream)
}

/// Keep the gateway mapping in one place for both target and SigV4 scope routing.
pub(super) fn service_upstream(service: ServiceId) -> Option<UpstreamService> {
    Some(match service {
        ServiceId::S3 => UpstreamService::GwS3,
        ServiceId::Ecr => UpstreamService::GwRegistry,
        ServiceId::Sqs => UpstreamService::GwSqs,
        ServiceId::Lambda => UpstreamService::GwFunction,
        ServiceId::RdsData => UpstreamService::GwRdb,
        ServiceId::DynamoDb | ServiceId::GamjaVector => UpstreamService::GwTable,
        ServiceId::Kms | ServiceId::SecretsManager | ServiceId::Sts => UpstreamService::IdVault,
        // Native id-vault paths impose their own scope/path pairing.
        ServiceId::Pki
        | ServiceId::Ssh
        | ServiceId::Branch
        | ServiceId::Stack
        | ServiceId::Iam
        | ServiceId::Kvstore => return None,
    })
}

/// One control-only path rule. `Under` matches the path itself and every `/`-separated
/// descendant (Ingress `Prefix`); `Exact` matches the path only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathRule {
    Exact(&'static str),
    Under(&'static str),
}

impl PathRule {
    pub fn matches(self, path: &str) -> bool {
        match self {
            Self::Exact(p) => path == p,
            Self::Under(p) => path_is_or_under(path, p),
        }
    }
}

/// id-vault Control Plane native paths (vault lifecycle and IdP directory/settings management).
/// Internal-only: `--role data` denies them, no public ingress forwards them, and `--role
/// control` dials gamja-id only for clients inside the restricting `id_vault_admin_cidrs`.
pub(super) const ID_VAULT_CONTROL_PATHS: &[PathRule] = &[
    PathRule::Under("/v1/sys"),
    PathRule::Exact("/v1/idp/jwks/rotate"),
    PathRule::Under("/v1/idp/tenants"),
    PathRule::Under("/v1/idp/users"),
    PathRule::Under("/v1/idp/groups"),
    PathRule::Under("/v1/idp/clients"),
    PathRule::Under("/v1/idp/settings/email"),
    PathRule::Exact("/v1/idp/simulate-token"),
];

/// Public control-only paths. Minus [`CONTROL_ONLY_EXCEPTIONS`] this is the single path set a
/// shared data host forwards to `--role control`; [`ID_VAULT_CONTROL_PATHS`] are never in it.
pub(super) const CONTROL_ONLY_PATHS: &[PathRule] = &[
    PathRule::Under("/v1/kvstore"),
    PathRule::Under("/v1/rdb"),
    PathRule::Under("/auth/scim"),
    // SCIM 2.0 provisioning (`crates/auth` `/scim/v2/*`, Admin Console only).
    PathRule::Under("/scim"),
    PathRule::Exact("/auth/admin/disable"),
    PathRule::Under("/auth/v1/authz"),
    PathRule::Under("/console/api/snapshot"),
    PathRule::Under("/console/api/cluster"),
    PathRule::Under("/console/api/admin"),
    PathRule::Under("/console/api/ops"),
    PathRule::Under("/console/api/autopilot"),
    PathRule::Under("/console/api/events"),
    PathRule::Under("/console/api/hooks"),
    PathRule::Under("/console/api/tables"),
    PathRule::Exact("/console/api/placement/preview"),
    PathRule::Exact("/console/api/operations"),
];

/// Session-scoped probes under a control-only prefix that stay on `--role data`.
pub(super) const CONTROL_ONLY_EXCEPTIONS: &[PathRule] =
    &[PathRule::Exact("/auth/v1/authz/capabilities")];

fn any_rule(rules: &[PathRule], path: &str) -> bool {
    rules.iter().any(|r| r.matches(path))
}

pub(super) fn is_id_vault_control_path(path: &str) -> bool {
    any_rule(ID_VAULT_CONTROL_PATHS, path)
}

pub(super) fn is_id_vault_data_path(method: &str, path: &str) -> bool {
    (method.eq_ignore_ascii_case("POST") && path == STS_PATH)
        || (method.eq_ignore_ascii_case("GET") && path == "/verify-email")
        || path.starts_with("/.well-known/")
        || path.starts_with("/oauth/")
        || path.starts_with("/oauth2/")
        || path.starts_with("/v1/secret/data/")
        || path == "/v1/auth/kubernetes/login"
        || path == "/v1/auth/jwt/login"
        || path.starts_with("/v1/pki/issue/")
        || path.starts_with("/v1/ssh/sign/")
        || path.starts_with("/v1/idp/email/")
}

pub(super) fn is_rdb_data_path(method: &str, path: &str) -> bool {
    method.eq_ignore_ascii_case("POST")
        && matches!(
            path,
            "/Execute"
                | "/BatchExecute"
                | "/BeginTransaction"
                | "/CommitTransaction"
                | "/RollbackTransaction"
        )
}

pub(super) fn is_admin_console_path(path: &str) -> bool {
    if path == "/console" || path == "/console/" {
        return true;
    }
    if let Some(rest) = path.strip_prefix("/console/api/") {
        return rest == "snapshot"
            || rest == "cluster/snapshot"
            || rest == "placement/preview"
            || rest == "operations"
            || rest.starts_with("admin/")
            || rest == "admin"
            || rest.starts_with("ops/")
            || rest == "ops"
            || rest.starts_with("autopilot/")
            || rest == "autopilot"
            || rest.starts_with("events/")
            || rest == "events"
            || rest.starts_with("hooks")
            || rest.starts_with("tables/");
    }
    if path.starts_with("/console/") {
        return true;
    }
    is_access_denial_path(path)
        || path_is_or_under(path, "/auth/v1/authz")
        || path_is_or_under(path, "/auth/scim")
        || path_is_or_under(path, "/scim")
        || path == "/auth/admin/disable"
        || is_shared_auth_session_path(path)
}

pub(super) fn is_user_console_path(path: &str) -> bool {
    if path == "/console" || path == "/console/" {
        return true;
    }
    if path.starts_with("/console/api/") {
        return path_is_or_under(path, "/console/api/user");
    }
    if path.starts_with("/console/") {
        return true;
    }
    is_user_auth_front_door_path(path)
}

/// User-facing `auth::Authority` HTTP routes: sessions/SSO, DAV credentials, static keys,
/// revocation, and the session capability probe.
pub(super) fn is_user_auth_front_door_path(path: &str) -> bool {
    is_shared_auth_session_path(path)
        || path.starts_with("/auth/v1/static-keys")
        || path == "/auth/dav/credentials"
        || path == "/auth/revoke"
        || path == "/auth/v1/authz/capabilities"
}

fn is_access_denial_path(path: &str) -> bool {
    const LIST_PATH: &str = "/auth/v1/denials";
    path == LIST_PATH
        || path
            .strip_prefix(LIST_PATH)
            .and_then(|suffix| suffix.strip_prefix('/'))
            .is_some_and(|request_id| validate_request_id(request_id).is_ok())
}

fn is_shared_auth_session_path(path: &str) -> bool {
    matches!(
        path,
        "/auth/status" | "/auth/session" | "/auth/local/login" | "/auth/logout"
    ) || path.starts_with("/auth/oidc/")
        || path.starts_with("/auth/saml/")
}

pub(super) fn is_control_only_path(path: &str) -> bool {
    (is_id_vault_control_path(path) || any_rule(CONTROL_ONLY_PATHS, path))
        && !any_rule(CONTROL_ONLY_EXCEPTIONS, path)
}

pub(super) fn is_data_only_path(method: &str, path: &str) -> bool {
    is_id_vault_data_path(method, path)
        || path_is_or_under(path, contracts::public_api::STACK_PATH)
        || path == STS_PATH
        || path_is_or_under(path, "/v2")
        || path_is_or_under(path, "/dav")
        || is_rdb_data_path(method, path)
        || path_is_or_under(path, "/console/api/user")
        || path.starts_with("/auth/v1/static-keys")
        || path == "/auth/dav/credentials"
        || path == "/auth/revoke"
        || path == "/auth/v1/authz/capabilities"
}

pub(super) fn is_data_only_host(cfg: &RouterConfig, host: Option<&str>) -> bool {
    let Some(h) = host else { return false };
    if is_s3_host(cfg, Some(h)) {
        return true;
    }
    host_matches(Some(h), cfg.console_host.as_deref())
        || host_matches(Some(h), cfg.registry_host.as_deref())
        || host_matches(Some(h), cfg.webdav_host.as_deref())
        || host_matches(Some(h), cfg.table_host.as_deref())
        || host_matches(Some(h), cfg.sqs_host.as_deref())
        || host_matches(Some(h), cfg.function_host.as_deref())
        || host_matches(Some(h), cfg.rdb_data_host.as_deref())
        || host_matches(Some(h), cfg.id_vault_host.as_deref())
}

pub(super) fn is_console_static_asset(path: &str) -> bool {
    path.starts_with("/assets/") || path == "/favicon.ico" || path == "/favicon.svg"
}

#[cfg(test)]
thread_local! { pub(super) static DECODED_PAIRS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }

pub(super) struct RoutingSignals<'a> {
    pub service: Option<Cow<'a, str>>,
    pub unsigned: bool,
    presign_marker: bool,
}

impl<'a> RoutingSignals<'a> {
    pub(super) fn new(authorization: Option<&'a str>, query: Option<&str>) -> Self {
        // A valid header also rules out unsigned and cookie-only denial routing.
        if let Some(service) = authorization.and_then(extract_auth_header_sigv4_service) {
            return Self {
                service: Some(Cow::Borrowed(service)),
                unsigned: false,
                presign_marker: false,
            };
        }
        let mut algorithm = false;
        let mut credential = None;
        let mut signature = false;
        if let Some(query) = query {
            for (key, value) in model::encoding::parse_urlencoded_pairs(query.as_bytes()) {
                #[cfg(test)]
                DECODED_PAIRS.set(DECODED_PAIRS.get() + 1);
                match key.as_str() {
                    "X-Amz-Algorithm" if value == "AWS4-HMAC-SHA256" => algorithm = true,
                    "X-Amz-Credential" => credential = Some(value),
                    "X-Amz-Signature" => signature = true,
                    _ => {}
                }
            }
        }
        let service = credential
            .as_deref()
            .filter(|_| algorithm)
            .and_then(parse_credential_service)
            .map(|s| Cow::Owned(s.to_owned()));
        Self {
            unsigned: authorization.is_none() && service.is_none(),
            service,
            presign_marker: signature || credential.is_some(),
        }
    }
}

/// Extract AWS SigV4 service scope from either `Authorization: AWS4-HMAC-SHA256 ...`
/// or presigned query parameters (`X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=...`).
///
/// Presign query keys and values are URL-decoded via `model::encoding::parse_urlencoded_pairs`
/// to stay consistent with `auth::sigv4::presign`.
pub fn extract_sigv4_service<'a>(
    authorization: Option<&'a str>,
    query: Option<&'a str>,
) -> Option<Cow<'a, str>> {
    RoutingSignals::new(authorization, query).service
}

fn extract_auth_header_sigv4_service(auth: &str) -> Option<&str> {
    let trimmed = auth.trim();
    if !trimmed.starts_with("AWS4-HMAC-SHA256") {
        return None;
    }
    let cred_idx = trimmed.find("Credential=")?;
    let rest = &trimmed[cred_idx + "Credential=".len()..];
    let cred = rest.split([',', ' ']).next()?;
    parse_credential_service(cred)
}

/// Parse decoded `<access_key>/<date>/<region>/<service>/aws4_request`.
fn parse_credential_service(cred: &str) -> Option<&str> {
    let mut parts = cred.split('/');
    let ak = parts.next()?;
    let _date = parts.next()?;
    let _region = parts.next()?;
    let svc = parts.next()?;
    let terminator = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if !ak.is_empty() && !svc.is_empty() && terminator == "aws4_request" {
        Some(svc)
    } else {
        None
    }
}

pub(super) fn query_has_cache_cluster_action(query: Option<&str>) -> bool {
    let Some(q) = query else { return false };
    q.split('&').any(|pair| {
        pair.split_once('=')
            .is_some_and(|(k, v)| k == "Action" && v.contains("CacheCluster"))
    })
}

pub(super) fn path_is_or_under(path: &str, prefix: &str) -> bool {
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

pub fn strip_host_port(host: &str) -> &str {
    let h = host.trim();
    if let Some(bracketed) = h.strip_prefix('[')
        && let Some(end) = bracketed.find(']')
    {
        return &h[..=end + 1];
    }
    h.split(':').next().unwrap_or(h)
}

pub(super) fn host_matches(req_host: Option<&str>, configured: Option<&str>) -> bool {
    match (req_host, configured) {
        (Some(a), Some(b)) if !b.is_empty() => a.eq_ignore_ascii_case(strip_host_port(b)),
        _ => false,
    }
}

fn is_subdomain_of(host: &str, suffix: &str) -> bool {
    if host.len() <= suffix.len() + 1 {
        return false;
    }
    let split = host.len() - suffix.len();
    host.as_bytes()[split - 1] == b'.' && host[split..].eq_ignore_ascii_case(suffix)
}
