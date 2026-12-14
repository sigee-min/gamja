#![forbid(unsafe_code)]
//! Bounded HTTP/2 + HTTP/1.1 (cluster mTLS) front-end router shared by `gamja-console-user` and `gamja-console-admin`
//! (`:8080`).
//!
//! Each binary composes its own surface router (`user_server` / `admin_server`) on top of the
//! shared accept loop, transport check, and IAM route-requirement gate here; every path outside
//! that surface fails closed with `404` before any delegation to
//! [`auth::Authority::handle_http_request`].

#[cfg(feature = "admin")]
mod admin_server;
#[cfg(feature = "admin")]
mod autorag;
#[cfg(feature = "admin")]
mod branch;
mod catalog_codec;
mod codec;
#[cfg(feature = "admin")]
mod console_ui;
#[cfg(feature = "admin")]
mod events_hooks;
#[cfg(feature = "admin")]
mod ops;
#[cfg(feature = "admin")]
mod projection;
mod requirements;
#[cfg(feature = "admin")]
mod requirements_admin;
mod requirements_routes;
#[cfg(feature = "user")]
mod requirements_user;
#[cfg(feature = "admin")]
mod shield;
mod sse;
#[cfg(feature = "admin")]
mod sse_hub;
#[cfg(feature = "user")]
pub mod user;
#[cfg(feature = "user")]
mod user_server;

#[cfg(feature = "admin")]
use admin_server::{AdminRouteCtx, AdminRouteMethod, AdminRouterState};
#[cfg(feature = "admin")]
pub use admin_server::{AdminRouterParams, start_admin_router};
#[cfg(feature = "user")]
use user_server::UserRouterState;
#[cfg(feature = "user")]
pub use user_server::{UserRouterParams, start_user_router};

use crate::{
    config::ConsoleConfig,
    shared::{
        auth_gate::{ConsoleHttpAuth, authorize_http_caller, require_authorized},
        error_mapper::{ApiResult, ConsoleErrorMapper},
    },
};
use auth::{
    Authority,
    http::{HttpReply, front_door::FrontDoorTransport},
};
use gateway_kit::http::{
    ClusterTlsSlot, HttpServerConfig, PeerRole, forwarded::request_edge_transport, serve_api_http,
};
use http::{Method, Request, Response};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use model::{Error, Result};
use std::{future::Future, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{net::TcpListener, sync::watch, task::JoinHandle};

use codec::{
    RouterBoxBody as BoxBody, boxed_text, map_error_response, parse_as_of_header,
    parse_branch_header, reject_as_of_for_unsupported_endpoint,
};
use requirements::{ResolvedRequirement, resolve_route_requirement};

/// Maximum concurrent Console HTTP/2 + HTTP/1.1 mTLS connections.
///
/// Raised from `64` to `512` so `MAX_SSE_SUBSCRIBERS = 128` (`<= 25%`) can never starve
/// normal Console REST and login traffic.
pub(super) const MAX_CONSOLE_CONNS: usize = 512;

/// TLS handshake + request-header read deadline for the Console listener.
const CONSOLE_HEADER_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone)]
pub struct RouterConfig {
    pub public_origin: String,
    /// Canonical gateway security-sync freshness tracker shared with the `security-sync` task.
    /// It starts at `0` (never synced), so authenticated requests fail closed until the first
    /// successful quarantine + revocation + authz-epoch pass and again once the pass is staler
    /// than `DEFAULT_SECURITY_MAX_STALENESS_MS`.
    pub security_sync: Arc<gateway_kit::security::SecuritySyncTracker>,
}

impl RouterConfig {
    pub fn from_console(cfg: &ConsoleConfig) -> Result<Self> {
        let auth_cfg = cfg.build_auth_config()?;
        Ok(Self {
            public_origin: auth_cfg
                .network
                .public_origin
                .origin()
                .ascii_serialization(),
            security_sync: Arc::new(gateway_kit::security::SecuritySyncTracker::new(
                0,
                gateway_kit::security::DEFAULT_SECURITY_MAX_STALENESS_MS,
            )),
        })
    }
}

pub struct ConsoleHttpServer {
    address: SocketAddr,
    stop: watch::Sender<bool>,
    task: JoinHandle<Result<()>>,
}

impl ConsoleHttpServer {
    pub fn local_addr(&self) -> SocketAddr {
        self.address
    }

    pub async fn shutdown(self) -> Result<()> {
        let _ = self.stop.send(true);
        self.task
            .await
            .map_err(|_| Error::ResourceExhausted("console http router failed".into()))?
    }
}

/// One console surface (user portal or admin console) served by the shared accept loop.
/// `transport` is resolved by the forwarded-trust SSOT: `X-Forwarded-*` is honored only from
/// the verified `PeerRole::Edge` mTLS peer (`edge-control` / `edge-data`).
pub(super) trait SurfaceRouter: Send + Sync + 'static {
    fn route(
        &self,
        req: Request<Incoming>,
        transport: FrontDoorTransport,
    ) -> impl Future<Output = HttpReply> + Send;
}

/// Serve `build(stopping)` on the already-bound listener as HTTP/2 (`h2`) + HTTP/1.1 over hot-reloadable
/// cluster mTLS ([`Http2Tuning::api`](gateway_kit::http::Http2Tuning::api), `PeerRole::Edge`
/// allowlist, RFC 9113 `:authority` -> `Host` normalization) with bounded connections and
/// graceful drain. Without cluster PKI (`tls = None`) only loopback binds are served.
pub(super) fn serve_surface<S, F>(
    listener: TcpListener,
    tls: Option<ClusterTlsSlot>,
    drain_timeout: Duration,
    build: F,
) -> Result<ConsoleHttpServer>
where
    S: SurfaceRouter,
    F: FnOnce(watch::Receiver<bool>) -> S,
{
    let address = listener.local_addr().map_err(Error::backend)?;
    let (stop, stopping) = watch::channel(false);
    let ctx = Arc::new(build(stopping.clone()));
    let config = HttpServerConfig::api(MAX_CONSOLE_CONNS, CONSOLE_HEADER_TIMEOUT, drain_timeout)
        .with_allowed_roles([PeerRole::Edge]);
    let task = tokio::spawn(serve_api_http(
        listener,
        tls,
        config,
        stopping,
        move |req, peer| {
            let ctx = Arc::clone(&ctx);
            async move {
                match peer {
                    Some(peer) => {
                        let transport = request_edge_transport(&req, Some(peer.ip()));
                        ctx.route(req, transport).await
                    }
                    None => not_found_reply(),
                }
            }
        },
    ));

    Ok(ConsoleHttpServer {
        address,
        stop,
        task,
    })
}

fn into_http_reply(resp: Response<BoxBody>) -> HttpReply {
    resp.map(|b| b.map_err(|never| match never {}).boxed_unsync())
}

/// Fail-closed `404` returned for every path outside the serving binary's surface.
fn not_found_reply() -> HttpReply {
    into_http_reply(boxed_text(404, "not found"))
}

/// Reject requests arriving over an untrusted transport (`403`): only HTTPS via the verified
/// Edge hop (or direct mTLS) or a direct plaintext loopback fixture is admitted.
fn reject_untrusted_transport(transport: FrontDoorTransport) -> bool {
    transport.require_https_or_loopback(true).is_err()
}

/// Enforce the static IAM route requirement for an already-authenticated caller; unknown
/// `/console/api/*` and `/auth/v1/authz/*` routes fail closed with `404`.
pub(super) async fn enforce_route_requirement(
    authority: &Authority,
    auth: &ConsoleHttpAuth,
    method: &Method,
    path: &str,
    query: &str,
) -> ApiResult<()> {
    let Some(req) = resolve_route_requirement(method, path, query) else {
        if path.starts_with("/console/api/") || path.starts_with("/auth/v1/authz/") {
            return Err(Error::NotFound.into());
        }
        return Ok(());
    };
    if let ResolvedRequirement::Authorize { action, resource } = req {
        require_authorized(
            authority,
            auth,
            action,
            &resource,
            "operation denied by IAM policy",
        )
        .await?;
    }
    Ok(())
}

/// Outcome of gating a request delegated to `Authority` or `ConsoleHttpHandler`: the
/// authenticated caller (`None` for public routes) and the `x-gamja-branch` selector.
type DelegatedGate = (Option<ConsoleHttpAuth>, Option<String>);

/// Parse branch/as-of headers, then authenticate + authorize a delegated request against the
/// static requirement table (public routes skip authentication).
async fn gate_delegated_request<B>(
    authority: &Authority,
    cfg: &RouterConfig,
    req: &Request<B>,
) -> std::result::Result<DelegatedGate, Box<HttpReply>> {
    let fail = |err: Error| Box::new(into_http_reply(map_error_response(&err)));
    let branch = parse_branch_header(req.headers()).map_err(fail)?;
    let as_of = parse_as_of_header(req.headers()).map_err(fail)?;
    let path = req.uri().path();
    let query = req.uri().query().unwrap_or("");
    if path.starts_with("/console/api/") {
        reject_as_of_for_unsupported_endpoint(req.method(), as_of).map_err(fail)?;
    }
    let requirement = match resolve_route_requirement(req.method(), path, query) {
        Some(ResolvedRequirement::Public) | None => {
            return Ok((None, branch));
        }
        Some(requirement) => requirement,
    };
    let auth = authorize_http_caller(
        authority,
        &cfg.security_sync,
        req.method(),
        req.headers(),
        &cfg.public_origin,
    )
    .await
    .map_err(fail)?;
    if let ResolvedRequirement::Authorize { action, resource } = requirement
        && let Err(err) = require_authorized(
            authority,
            &auth,
            action,
            &resource,
            "operation denied by IAM policy",
        )
        .await
    {
        return Err(Box::new(into_http_reply(
            ConsoleErrorMapper::user_to_response(&err),
        )));
    }
    Ok((Some(auth), branch))
}

#[cfg(test)]
pub(super) mod tests {
    use std::{
        collections::{BTreeMap, BTreeSet},
        fs,
        path::{Path, PathBuf},
    };

    const CONSOLE_API_PREFIX: &str = "/console/api/";

    #[test]
    fn transport_admission_allows_only_direct_plaintext_loopback_fixtures() {
        use super::{FrontDoorTransport, reject_untrusted_transport};
        use std::net::{IpAddr, Ipv4Addr};

        let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
        assert!(!reject_untrusted_transport(
            FrontDoorTransport::direct_plaintext(loopback)
        ));
        assert!(reject_untrusted_transport(FrontDoorTransport::resolved(
            Some(loopback),
            Some(false),
        )));
        assert!(!reject_untrusted_transport(FrontDoorTransport::resolved(
            Some(loopback),
            Some(true),
        )));
    }

    fn parse_openapi_paths(yaml: &str) -> Result<BTreeSet<String>, Vec<String>> {
        let mut paths = BTreeSet::new();
        let mut duplicates = Vec::new();
        let mut in_paths = false;

        for line in yaml.lines() {
            let trimmed_end = line.trim_end();
            if !in_paths {
                if trimmed_end == "paths:" {
                    in_paths = true;
                }
                continue;
            }
            if trimmed_end.is_empty() || trimmed_end.trim_start().starts_with('#') {
                continue;
            }
            if !line.starts_with(' ') {
                break;
            }
            if let Some(rest) = trimmed_end.strip_prefix("  /")
                && let Some(key) = rest.strip_suffix(':')
                && !key.is_empty()
                && !key.contains(char::is_whitespace)
            {
                let full_path = format!("/{key}");
                if !paths.insert(full_path.clone()) {
                    duplicates.push(full_path);
                }
            }
        }

        if duplicates.is_empty() {
            Ok(paths)
        } else {
            Err(duplicates)
        }
    }

    pub(super) fn extract_exact_console_api_routes(source: &str) -> BTreeSet<String> {
        let prod = source.split("#[cfg(test)]").next().unwrap_or(source);
        let bytes = prod.as_bytes();
        let mut routes = BTreeSet::new();
        let mut i = 0;

        while i < bytes.len() {
            if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            if bytes[i] == b'"' {
                i += 1;
                let start = i;
                while i < bytes.len() {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        i += 2;
                        continue;
                    }
                    if bytes[i] == b'"' {
                        let literal = &prod[start..i];
                        if literal.starts_with(CONSOLE_API_PREFIX) && !literal.ends_with('/') {
                            routes.insert(literal.to_owned());
                        }
                        i += 1;
                        break;
                    }
                    i += 1;
                }
                continue;
            }
            i += 1;
        }

        routes
    }

    pub(super) fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
        let mut entries: Vec<_> = fs::read_dir(dir)
            .unwrap_or_else(|err| {
                panic!("failed to read router directory {}: {err}", dir.display())
            })
            .map(|entry| entry.expect("dir entry"))
            .collect();
        entries.sort_by_key(|entry| entry.path());
        for entry in entries {
            let path = entry.path();
            if path.is_dir() {
                collect_rs_files(&path, out);
            } else if path.extension().and_then(|ext| ext.to_str()) == Some("rs") {
                out.push(path);
            }
        }
    }

    #[test]
    fn openapi_spec_documents_every_exact_console_router_route() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let spec_path = manifest_dir.join("../../docs/openapi/gamja-console.yaml");
        let spec_yaml = model::fs::read_text(&spec_path, 4 * 1024 * 1024)
            .unwrap_or_else(|err| panic!("failed to read {}: {err}", spec_path.display()));
        let openapi_paths = parse_openapi_paths(&spec_yaml).unwrap_or_else(|dups| {
            panic!(
                "duplicate path entries in {}: {dups:?}",
                spec_path.display()
            )
        });
        assert!(
            openapi_paths.len() >= 40,
            "expected parsed OpenAPI paths from {}, got only {}",
            spec_path.display(),
            openapi_paths.len()
        );

        let router_dir = manifest_dir.join("src/router");
        let mut source_files = Vec::new();
        collect_rs_files(&router_dir, &mut source_files);
        source_files.push(manifest_dir.join("src/autopilot_proxy.rs"));
        assert!(
            !source_files.is_empty(),
            "expected router source files in {}",
            router_dir.display()
        );

        let mut registered: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for file in source_files {
            let content = model::fs::read_text(&file, 4 * 1024 * 1024)
                .unwrap_or_else(|err| panic!("failed to read {}: {err}", file.display()));
            let rel = file
                .strip_prefix(manifest_dir)
                .unwrap_or(&file)
                .display()
                .to_string();
            for route in extract_exact_console_api_routes(&content) {
                registered.entry(route).or_default().push(rel.clone());
            }
        }
        assert!(
            registered.len() >= 40,
            "expected at least 40 exact /console/api/* routes in router sources, found {}",
            registered.len()
        );

        let missing: Vec<String> = registered
            .iter()
            .filter(|(route, _)| !openapi_paths.contains(*route))
            .map(|(route, files)| format!("{route} (from {})", files.join(", ")))
            .collect();
        assert!(
            missing.is_empty(),
            "Console router exact routes missing from {}:\n  - {}",
            spec_path.display(),
            missing.join("\n  - ")
        );
    }

    #[test]
    fn openapi_parity_helpers_detect_missing_routes_and_ignore_prefixes_and_tests() {
        let sample_yaml = "\
openapi: 3.1.0
paths:
  /console/api/a:
    get:
      summary: A
  /console/api/b:
    post:
      summary: B
components:
  schemas: {}
";
        let paths = parse_openapi_paths(sample_yaml).expect("unique paths");
        assert_eq!(
            paths,
            BTreeSet::from(["/console/api/a".to_owned(), "/console/api/b".to_owned()])
        );

        let dup_yaml = "paths:\n  /console/api/a:\n  /console/api/a:\n";
        assert_eq!(
            parse_openapi_paths(dup_yaml),
            Err(vec!["/console/api/a".to_owned()])
        );

        let sample_rs = r#"
// "/console/api/commented"
fn route(p: &str) -> bool {
    p == "/console/api/a"
        || p == "/console/api/undocumented"
        || p.starts_with("/console/api/prefix/")
}
#[cfg(test)]
mod tests {
    const IGNORED: &str = "/console/api/test_only";
}
"#;
        let routes = extract_exact_console_api_routes(sample_rs);
        assert_eq!(
            routes,
            BTreeSet::from([
                "/console/api/a".to_owned(),
                "/console/api/undocumented".to_owned(),
            ])
        );
        assert!(!paths.contains("/console/api/undocumented"));
    }
}
