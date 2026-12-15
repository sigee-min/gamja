#![forbid(unsafe_code)]
//! Pure, deterministic Role-Partitioned Routing SSOT for `gamja-edge`.
//!
//! Zero I/O, zero allocations on the hot path where possible, and strict fail-closed
//! separation between `--role control` and `--role data` (Law 1: zero combined mode).
//! Zero NFS (`:2049`) routes or config fields exist anywhere in this module.

use contracts::public_api::{STS_PATH, ServiceId};
use serde::{Deserialize, Serialize};

#[path = "router_match.rs"]
mod matchers;

use matchers::{
    CONTROL_ONLY_EXCEPTIONS, CONTROL_ONLY_PATHS, RoutingSignals, host_matches,
    is_admin_console_path, is_console_static_asset, is_control_only_path, is_data_only_host,
    is_data_only_path, is_id_vault_control_path, is_id_vault_data_path, is_rdb_data_path,
    is_s3_host, is_user_console_path, path_is_or_under, query_has_cache_cluster_action,
    route_amz_target, route_data_by_host, service_upstream,
};
pub use matchers::{PathRule, extract_sigv4_service, strip_host_port};

/// Mandatory fail-closed deployment role. There is intentionally no `Both` variant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EdgeRole {
    Control,
    Data,
}

impl EdgeRole {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "control" => Some(Self::Control),
            "data" => Some(Self::Data),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Control => "control",
            Self::Data => "data",
        }
    }
}

/// Canonical upstream services reachable from `gamja-edge`.
/// NFS (`:2049`) is intentionally absent by construction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UpstreamService {
    ConsoleAdmin,
    ConsoleUser,
    IdVault,
    GwS3,
    GwRegistry,
    GwWebdav,
    GwTable,
    GwSqs,
    GwFunction,
    GwRdb,
    GwKvstore,
    GwRdbMgmt,
}

impl UpstreamService {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ConsoleAdmin => "console-admin",
            Self::ConsoleUser => "console-user",
            Self::IdVault => "id-vault",
            Self::GwS3 => "gw-s3",
            Self::GwRegistry => "gw-registry",
            Self::GwWebdav => "gw-webdav",
            Self::GwTable => "gw-table",
            Self::GwSqs => "gw-sqs",
            Self::GwFunction => "gw-function",
            Self::GwRdb => "gw-rdb",
            Self::GwKvstore => "gw-kvstore",
            Self::GwRdbMgmt => "gw-rdb-mgmt",
        }
    }

    /// True for streaming object/blob/DAV gateways that use 300s idle-per-chunk timeouts.
    pub const fn is_streaming_gateway(self) -> bool {
        matches!(self, Self::GwS3 | Self::GwRegistry | Self::GwWebdav)
    }

    /// True for services where response compression must be disabled.
    pub const fn disable_compression(self) -> bool {
        matches!(self, Self::GwS3 | Self::GwRegistry)
    }
}

/// Outcome of pure edge route evaluation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteTarget {
    Proxy(UpstreamService),
    Redirect { status: u16, location: &'static str },
    Deny { status: u16, reason: &'static str },
}

/// Hostname and optional-service configuration for the pure router.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RouterConfig {
    /// Dedicated hostname for Admin Console (`--role control`).
    pub admin_console_host: Option<String>,
    /// Dedicated hostname for KVStore Management HTTP (`--role control`).
    pub kvstore_host: Option<String>,
    /// Enable KVStore Management HTTP routes on `--role control`.
    pub kvstore_enabled: bool,
    /// Enable future RDB Management HTTP routes on `--role control`.
    pub rdb_mgmt_enabled: bool,
    /// Dedicated data-plane hostnames (`--role data`).
    pub console_host: Option<String>,
    pub s3_host: Option<String>,
    pub registry_host: Option<String>,
    pub webdav_host: Option<String>,
    pub table_host: Option<String>,
    pub sqs_host: Option<String>,
    pub function_host: Option<String>,
    pub rdb_data_host: Option<String>,
    pub id_vault_host: Option<String>,
    /// Redirect unsigned `/` -> `/console/` on unified single-host data mode (default true).
    pub unified_root_redirect: bool,
}

impl Default for RouterConfig {
    fn default() -> Self {
        Self::unified_default()
    }
}

impl RouterConfig {
    pub fn unified_default() -> Self {
        Self {
            unified_root_redirect: true,
            admin_console_host: None,
            kvstore_host: None,
            kvstore_enabled: false,
            rdb_mgmt_enabled: false,
            console_host: None,
            s3_host: None,
            registry_host: None,
            webdav_host: None,
            table_host: None,
            sqs_host: None,
            function_host: None,
            rdb_data_host: None,
            id_vault_host: None,
        }
    }
}

/// Borrowed HTTP request metadata fed into the pure router.
#[derive(Clone, Copy, Debug, Default)]
pub struct RequestMeta<'a> {
    pub host: Option<&'a str>,
    pub method: &'a str,
    pub path: &'a str,
    pub query: Option<&'a str>,
    pub authorization: Option<&'a str>,
    pub amz_target: Option<&'a str>,
    /// A Console session cookie name was present. Console validates its value.
    pub console_session_present: bool,
}

/// The public control-only path set a shared data host forwards to `--role control` (deploy
/// SSOT). The internal-only id-vault management paths are never part of it: `--role data`
/// denies them, so the public ingress rejects them on the data host.
///
/// Yields `(rule, included)`: included rules first, then the exceptions that stay on
/// `--role data`. `gamja-edge control-paths` prints it so Helm Ingress is parity-checked
/// against this router instead of a hand-copied list.
pub fn control_only_path_rules() -> impl Iterator<Item = (PathRule, bool)> {
    CONTROL_ONLY_PATHS
        .iter()
        .map(|r| (*r, true))
        .chain(CONTROL_ONLY_EXCEPTIONS.iter().map(|r| (*r, false)))
}

/// One `<include|exclude> <exact|under> <path>` line per [`control_only_path_rules`].
pub fn render_control_paths() -> String {
    control_only_path_rules()
        .map(|(rule, included)| {
            let (kind, path) = match rule {
                PathRule::Exact(p) => ("exact", p),
                PathRule::Under(p) => ("under", p),
            };
            let verb = if included { "include" } else { "exclude" };
            format!("{verb} {kind} {path}\n")
        })
        .collect()
}

/// Only the selected Console's event endpoint may bypass the peer read deadline.
pub fn is_sse_request(service: UpstreamService, method: &str, path: &str) -> bool {
    method.eq_ignore_ascii_case("GET")
        && matches!(
            (service, path),
            (UpstreamService::ConsoleAdmin, "/console/api/events/stream")
                | (
                    UpstreamService::ConsoleUser,
                    "/console/api/user/events/stream"
                )
        )
}

/// Pure, deterministic, role-partitioned route evaluation.
pub fn route(role: EdgeRole, cfg: &RouterConfig, req: &RequestMeta<'_>) -> RouteTarget {
    let signals = RoutingSignals::new(req.authorization, req.query);
    match role {
        EdgeRole::Control => route_control(cfg, req, &signals),
        EdgeRole::Data => route_data(cfg, req, &signals),
    }
}

fn route_control(
    cfg: &RouterConfig,
    req: &RequestMeta<'_>,
    signals: &RoutingSignals<'_>,
) -> RouteTarget {
    let host = req.host.map(strip_host_port);
    let sigv4_svc = signals.service.as_deref();

    // 0. Fail-closed deny for any data-plane path, X-Amz-Target, or dedicated data host
    //    BEFORE accepting any management SigV4 scope (prevents cross-role dispatch to shared IdVault).
    if is_data_only_path(req.method, req.path) {
        return RouteTarget::Deny {
            status: 404,
            reason: "data path denied on control role",
        };
    }
    if req.amz_target.is_some() {
        return RouteTarget::Deny {
            status: 404,
            reason: "amz-target not mounted on control role",
        };
    }
    if is_data_only_host(cfg, host) {
        return RouteTarget::Deny {
            status: 404,
            reason: "data host denied on control role",
        };
    }

    // 1. id-vault Control Plane native paths paired with accepted auth scopes
    //    (bearer/vault token or SigV4 iam/sts/kms/secretsmanager per id-vault::http::mod).
    if is_id_vault_control_path(req.path) {
        if host_matches(host, cfg.kvstore_host.as_deref())
            || query_has_cache_cluster_action(req.query)
        {
            return RouteTarget::Deny {
                status: 404,
                reason: "conflicting kvstore signal on id-vault control path",
            };
        }
        return match sigv4_svc {
            None | Some("iam" | "sts" | "kms" | "secretsmanager") => {
                RouteTarget::Proxy(UpstreamService::IdVault)
            }
            Some(_) => RouteTarget::Deny {
                status: 404,
                reason: "sigv4 service not accepted on id-vault control path",
            },
        };
    }

    // 2. Dedicated KVStore host, path, or ElastiCache Action dispatch.
    //    Classified independently of `kvstore_enabled` so disabled or conflicting kvstore
    //    signals always fail closed instead of falling through to unrelated control routes.
    if host_matches(host, cfg.kvstore_host.as_deref())
        || path_is_or_under(req.path, "/v1/kvstore")
        || query_has_cache_cluster_action(req.query)
    {
        if !cfg.kvstore_enabled {
            return RouteTarget::Deny {
                status: 404,
                reason: "kvstore route disabled on control role",
            };
        }
        if is_admin_console_path(req.path) || path_is_or_under(req.path, "/v1/rdb") {
            return RouteTarget::Deny {
                status: 404,
                reason: "conflicting control path for kvstore route",
            };
        }
        return match sigv4_svc {
            None | Some("kvstore" | "elasticache") => {
                RouteTarget::Proxy(UpstreamService::GwKvstore)
            }
            Some(_) => RouteTarget::Deny {
                status: 404,
                reason: "conflicting sigv4 service for kvstore route",
            },
        };
    }

    // 3. Future RDB Management HTTP when enabled.
    if cfg.rdb_mgmt_enabled && path_is_or_under(req.path, "/v1/rdb") {
        return match sigv4_svc {
            None | Some("rds") => RouteTarget::Proxy(UpstreamService::GwRdbMgmt),
            Some(_) => RouteTarget::Deny {
                status: 404,
                reason: "conflicting sigv4 service for rdb management route",
            },
        };
    }

    // 4. Generic control-plane SigV4 APIs (e.g. AWS IAM/ElastiCache/RDS Query on `/`).
    if let Some(svc) = sigv4_svc {
        if is_admin_console_path(req.path) {
            // This is only a routing signal. Console verifies the full header,
            // body, account, entity and permission before reaching IAM.
            if svc == ServiceId::Iam.sigv4_name()
                && !req.console_session_present
                && req.query.is_none()
                && req.authorization.is_some_and(|auth| {
                    auth.split(',').any(|part| {
                        part.trim()
                            .strip_prefix("SignedHeaders=")
                            .is_some_and(|names| {
                                names
                                    .split(';')
                                    .any(|h| h == contracts::headers::STACK_MUTATION)
                            })
                    })
                })
                && let Some(path) = req.path.strip_prefix("/auth/v1/authz/")
            {
                let mut parts = path.split('/');
                if matches!(parts.next(), Some("policies" | "roles"))
                    && match (req.method, parts.next(), parts.next(), parts.next()) {
                        ("POST", None, None, None) => true,
                        ("GET" | "PUT" | "DELETE", Some(ns), Some(name), None) => {
                            !ns.is_empty() && !name.is_empty()
                        }
                        _ => false,
                    }
                {
                    return RouteTarget::Proxy(UpstreamService::ConsoleAdmin);
                }
            }
            return RouteTarget::Deny {
                status: 404,
                reason: "sigv4 service conflicts with admin console path",
            };
        }
        return match svc {
            "iam" => RouteTarget::Proxy(UpstreamService::IdVault),
            "kvstore" | "elasticache" if cfg.kvstore_enabled => {
                RouteTarget::Proxy(UpstreamService::GwKvstore)
            }
            "rds" if cfg.rdb_mgmt_enabled => RouteTarget::Proxy(UpstreamService::GwRdbMgmt),
            _ => RouteTarget::Deny {
                status: 404,
                reason: "service not mounted on control role",
            },
        };
    }

    // 5. Unsigned `/` -> 302 /console/.
    if req.path == "/" && signals.unsigned {
        return RouteTarget::Redirect {
            status: 302,
            location: "/console/",
        };
    }

    // 6. Admin Console routes (both dedicated adminConsoleHost and unified control host).
    if is_admin_console_path(req.path) {
        return RouteTarget::Proxy(UpstreamService::ConsoleAdmin);
    }

    // 7. Dedicated adminConsoleHost static assets under root (e.g. /assets/*).
    if host_matches(host, cfg.admin_console_host.as_deref()) && is_console_static_asset(req.path) {
        return RouteTarget::Proxy(UpstreamService::ConsoleAdmin);
    }

    RouteTarget::Deny {
        status: 404,
        reason: "route not mounted on control role",
    }
}

fn route_data(
    cfg: &RouterConfig,
    req: &RequestMeta<'_>,
    signals: &RoutingSignals<'_>,
) -> RouteTarget {
    let host = req.host.map(strip_host_port);
    let sigv4_svc = signals.service.as_deref();

    // 0. Fail-closed deny for any control-plane-only SigV4 service, path, or host. An S3
    //    request (dedicated S3 host, or `s3` SigV4 header/presigned scope) is resolved first:
    //    its path is a path-style bucket/key, so an object key that spells a control prefix
    //    (`/console/api/admin/...`) still reaches gw-s3 and never a control upstream.
    if matches!(sigv4_svc, Some("iam" | "rds" | "kvstore" | "elasticache")) {
        return RouteTarget::Deny {
            status: 404,
            reason: "control service denied on data role",
        };
    }
    let s3_request = sigv4_svc == Some(ServiceId::S3.sigv4_name()) || is_s3_host(cfg, host);
    if !s3_request && is_control_only_path(req.path) {
        return RouteTarget::Deny {
            status: 404,
            reason: "control path denied on data role",
        };
    }
    if host_matches(host, cfg.admin_console_host.as_deref())
        || host_matches(host, cfg.kvstore_host.as_deref())
    {
        return RouteTarget::Deny {
            status: 404,
            reason: "control host denied on data role",
        };
    }

    let host_target = route_data_by_host(cfg, host, req, signals);
    let host_svc = match host_target {
        Some(RouteTarget::Proxy(s)) => Some(s),
        _ => None,
    };
    let amz_target_svc = req.amz_target.and_then(route_amz_target);

    // 1. S3 precedence: a signed/presigned `s3` request or the dedicated S3 host is gw-s3
    //    whatever its path spells, unless another routing signal names a different upstream.
    if s3_request {
        let conflicting = host_svc.is_some_and(|h| h != UpstreamService::GwS3)
            || amz_target_svc.is_some()
            || sigv4_svc.is_some_and(|s| s != ServiceId::S3.sigv4_name());
        return if conflicting {
            RouteTarget::Deny {
                status: 404,
                reason: "conflicting routing signals for s3 request",
            }
        } else {
            RouteTarget::Proxy(UpstreamService::GwS3)
        };
    }

    if path_is_or_under(req.path, contracts::public_api::BRANCH_PATH) {
        return if req.method == "POST"
            && contracts::public_api::is_branch_path(req.path)
            && sigv4_svc == Some(ServiceId::Branch.sigv4_name())
            && req.authorization.is_some()
            && req.amz_target.is_none()
            && req.query.is_none_or(str::is_empty)
            && host_svc.is_none_or(|s| s == UpstreamService::ConsoleUser)
        {
            RouteTarget::Proxy(UpstreamService::ConsoleUser)
        } else {
            RouteTarget::Deny {
                status: 404,
                reason: "invalid branch routing signals",
            }
        };
    }

    if path_is_or_under(req.path, contracts::public_api::STACK_PATH) {
        return if req.method == "POST"
            && contracts::public_api::is_stack_path(req.path)
            && sigv4_svc == Some(ServiceId::Stack.sigv4_name())
            && req.authorization.is_some()
            && req.amz_target.is_none()
            && req.query.is_none_or(str::is_empty)
            && host_svc.is_none_or(|s| s == UpstreamService::IdVault)
        {
            RouteTarget::Proxy(UpstreamService::IdVault)
        } else {
            RouteTarget::Deny {
                status: 404,
                reason: "invalid stack routing signals",
            }
        };
    }

    // 2. Native IdVault data endpoints paired with their accepted SigV4 scopes
    //    (e.g. signed PKI `/v1/pki/issue/*` with `pki` scope, SSH `/v1/ssh/sign/*` with `ssh` scope).
    if let Some(native) = route_native_id_vault_data(req, sigv4_svc, host_svc, amz_target_svc) {
        return native;
    }

    // 3. Generic SigV4 Authorization service scope & presigned query.
    let resolved_sigv4 = if let Some(svc) = sigv4_svc {
        match ServiceId::from_sigv4(svc).and_then(service_upstream) {
            Some(upstream) => Some(upstream),
            _ => {
                return RouteTarget::Deny {
                    status: 404,
                    reason: "unknown sigv4 service on data role",
                };
            }
        }
    } else {
        None
    };

    // 4. Reject conflicting routing signals across host, SigV4 scope, and X-Amz-Target.
    if let (Some(s), Some(t)) = (resolved_sigv4, amz_target_svc)
        && s != t
    {
        return RouteTarget::Deny {
            status: 404,
            reason: "conflicting sigv4 service and x-amz-target",
        };
    }
    if let (Some(h), Some(s)) = (host_svc, resolved_sigv4)
        && h != s
    {
        return RouteTarget::Deny {
            status: 404,
            reason: "conflicting host and sigv4 service",
        };
    }
    if let (Some(h), Some(t)) = (host_svc, amz_target_svc)
        && h != t
    {
        return RouteTarget::Deny {
            status: 404,
            reason: "conflicting host and x-amz-target",
        };
    }

    if let Some(target) = host_target {
        return target;
    }
    if let Some(svc) = resolved_sigv4 {
        return RouteTarget::Proxy(svc);
    }
    if let Some(target) = amz_target_svc {
        return RouteTarget::Proxy(target);
    }

    // 5. Path/method dispatch.
    if path_is_or_under(req.path, "/v2") {
        return RouteTarget::Proxy(UpstreamService::GwRegistry);
    }
    if path_is_or_under(req.path, "/dav") {
        return RouteTarget::Proxy(UpstreamService::GwWebdav);
    }
    if is_rdb_data_path(req.method, req.path) {
        return RouteTarget::Proxy(UpstreamService::GwRdb);
    }
    if is_id_vault_data_path(req.method, req.path) {
        return RouteTarget::Proxy(UpstreamService::IdVault);
    }
    if is_user_console_path(req.path) {
        return RouteTarget::Proxy(UpstreamService::ConsoleUser);
    }

    // 6. Unsigned `/` -> 302 /console/ (unified single-host mode).
    if req.path == "/" && signals.unsigned && cfg.unified_root_redirect {
        return RouteTarget::Redirect {
            status: 302,
            location: "/console/",
        };
    }

    // 7. Default fallback -> gw-s3 (anonymous public bucket reads).
    RouteTarget::Proxy(UpstreamService::GwS3)
}

fn route_native_id_vault_data(
    req: &RequestMeta<'_>,
    sigv4_svc: Option<&str>,
    host_svc: Option<UpstreamService>,
    amz_target_svc: Option<UpstreamService>,
) -> Option<RouteTarget> {
    let allowed_scope: Option<&str> =
        if req.method.eq_ignore_ascii_case("POST") && req.path.starts_with("/v1/pki/issue/") {
            Some(ServiceId::Pki.sigv4_name())
        } else if req.method.eq_ignore_ascii_case("POST") && req.path.starts_with("/v1/ssh/sign/") {
            Some(ServiceId::Ssh.sigv4_name())
        } else if req.path.starts_with("/v1/secret/data/") {
            Some(ServiceId::SecretsManager.sigv4_name())
        } else if req.method.eq_ignore_ascii_case("POST") && req.path == STS_PATH {
            Some(ServiceId::Sts.sigv4_name())
        } else {
            return None;
        };

    if host_svc.is_some_and(|h| h != UpstreamService::IdVault)
        || amz_target_svc.is_some_and(|t| t != UpstreamService::IdVault)
    {
        return Some(RouteTarget::Deny {
            status: 404,
            reason: "conflicting host or target for id-vault native endpoint",
        });
    }
    if sigv4_svc.is_some() && sigv4_svc != allowed_scope {
        return Some(RouteTarget::Deny {
            status: 404,
            reason: "sigv4 service not accepted on id-vault native endpoint",
        });
    }
    Some(RouteTarget::Proxy(UpstreamService::IdVault))
}

#[cfg(test)]
#[path = "router_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "router_webdav_tests.rs"]
mod webdav_tests;
