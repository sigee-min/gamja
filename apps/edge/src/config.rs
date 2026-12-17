#![forbid(unsafe_code)]
//! Configuration schema, environment loading, and fail-closed validation for `gamja-edge`.
//!
//! Zero NFS (`:2049`) configuration fields exist anywhere in this module.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use gateway_kit::defaults::{check_distinct_port, parse_bool_env};
use ipnet::IpNet;
use model::{Error, Result};
use serde::{Deserialize, Serialize};

use crate::router::{EdgeRole, RouterConfig, UpstreamService};
use crate::security::RateLimitConfig;
use crate::tcp_config::{FORBIDDEN_NFS_PORT, TcpFrontdoorConfig};

pub const DEFAULT_EDGE_PORT: u16 = 8443;
pub const DEFAULT_METRICS_PORT: u16 = 9090;
pub const DEFAULT_AUTO_TLS_DIR: &str = "/run/gamja/edge-tls";
pub const DEFAULT_API_TIMEOUT_SECS: u64 = 60;
pub const DEFAULT_STREAMING_TIMEOUT_SECS: u64 = 300;
pub const DEFAULT_CONNECT_TIMEOUT_SECS: u64 = 3;
pub const DEFAULT_TOTAL_CONNECT_TIMEOUT_SECS: u64 = 5;
pub const DEFAULT_H2_PING_INTERVAL_SECS: u64 = 20;
pub const DEFAULT_MAX_H2_STREAMS: usize = 64;
pub const DEFAULT_API_MAX_BODY_BYTES: u64 = 64 * 1024 * 1024;
pub const DEFAULT_STREAMING_MAX_BODY_BYTES: u64 = 5 * 1024 * 1024 * 1024;
const MAX_CONFIG_BYTES: usize = contracts::validation::MAX_CONFIG_BYTES;

/// Downstream listener TLS mode.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "kebab-case")]
pub enum DownstreamTlsMode {
    /// Docker/local TLS mode: rustls TLS using explicit PEMs or auto-generated cert in `auto_cert_dir`.
    Tls {
        cert_path: Option<PathBuf>,
        key_path: Option<PathBuf>,
        #[serde(default = "default_auto_tls_dir")]
        auto_cert_dir: PathBuf,
    },
    /// Kubernetes mode behind Cilium Ingress TLS termination: plaintext HTTP/2 (h2c) + HTTP/1.1.
    Plaintext,
}

impl Default for DownstreamTlsMode {
    fn default() -> Self {
        Self::Tls {
            cert_path: None,
            key_path: None,
            auto_cert_dir: default_auto_tls_dir(),
        }
    }
}

fn default_auto_tls_dir() -> PathBuf {
    PathBuf::from(DEFAULT_AUTO_TLS_DIR)
}

/// Single upstream service target (`host:port` + TLS SNI).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamTarget {
    pub addr: String,
    pub sni: String,
}

impl UpstreamTarget {
    pub fn new(addr: impl Into<String>, sni: impl Into<String>) -> Self {
        Self {
            addr: addr.into(),
            sni: sni.into(),
        }
    }
}

/// All upstream service endpoints (zero NFS `:2049` field by construction).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UpstreamEndpoints {
    pub admin_console: UpstreamTarget,
    pub user_console: UpstreamTarget,
    pub id_vault: UpstreamTarget,
    pub gw_s3: UpstreamTarget,
    pub gw_registry: UpstreamTarget,
    pub gw_webdav: UpstreamTarget,
    pub gw_table: UpstreamTarget,
    pub gw_sqs: UpstreamTarget,
    pub gw_function: UpstreamTarget,
    pub gw_rdb: UpstreamTarget,
    pub gw_kvstore: Option<UpstreamTarget>,
    pub gw_rdb_mgmt: Option<UpstreamTarget>,
}

impl Default for UpstreamEndpoints {
    fn default() -> Self {
        Self {
            admin_console: UpstreamTarget::new("gamja-console-admin:8080", "gamja-console-admin"),
            user_console: UpstreamTarget::new("gamja-console-user:8080", "gamja-console-user"),
            id_vault: UpstreamTarget::new("gamja-id:8084", "gamja-id"),
            gw_s3: UpstreamTarget::new("gamja-gw-s3:9000", "gamja-gw-s3"),
            gw_registry: UpstreamTarget::new("gamja-gw-registry:5000", "gamja-gw-registry"),
            gw_webdav: UpstreamTarget::new("gamja-gw-webdav:8081", "gamja-gw-webdav"),
            gw_table: UpstreamTarget::new("gamja-gw-table:8000", "gamja-gw-table"),
            gw_sqs: UpstreamTarget::new("gamja-gw-sqs:8085", "gamja-gw-sqs"),
            gw_function: UpstreamTarget::new("gamja-gw-function:8087", "gamja-gw-function"),
            gw_rdb: UpstreamTarget::new("gamja-gw-rdb:8086", "gamja-gw-rdb"),
            gw_kvstore: None,
            gw_rdb_mgmt: None,
        }
    }
}

impl UpstreamEndpoints {
    pub fn resolve(&self, svc: UpstreamService) -> Option<&UpstreamTarget> {
        match svc {
            UpstreamService::ConsoleAdmin => Some(&self.admin_console),
            UpstreamService::ConsoleUser => Some(&self.user_console),
            UpstreamService::IdVault => Some(&self.id_vault),
            UpstreamService::GwS3 => Some(&self.gw_s3),
            UpstreamService::GwRegistry => Some(&self.gw_registry),
            UpstreamService::GwWebdav => Some(&self.gw_webdav),
            UpstreamService::GwTable => Some(&self.gw_table),
            UpstreamService::GwSqs => Some(&self.gw_sqs),
            UpstreamService::GwFunction => Some(&self.gw_function),
            UpstreamService::GwRdb => Some(&self.gw_rdb),
            UpstreamService::GwKvstore => self.gw_kvstore.as_ref(),
            UpstreamService::GwRdbMgmt => self.gw_rdb_mgmt.as_ref(),
        }
    }

    pub fn iter_configured(&self) -> impl Iterator<Item = (&'static str, &UpstreamTarget)> {
        [
            ("admin_console", Some(&self.admin_console)),
            ("user_console", Some(&self.user_console)),
            ("id_vault", Some(&self.id_vault)),
            ("gw_s3", Some(&self.gw_s3)),
            ("gw_registry", Some(&self.gw_registry)),
            ("gw_webdav", Some(&self.gw_webdav)),
            ("gw_table", Some(&self.gw_table)),
            ("gw_sqs", Some(&self.gw_sqs)),
            ("gw_function", Some(&self.gw_function)),
            ("gw_rdb", Some(&self.gw_rdb)),
            ("gw_kvstore", self.gw_kvstore.as_ref()),
            ("gw_rdb_mgmt", self.gw_rdb_mgmt.as_ref()),
        ]
        .into_iter()
        .filter_map(|(name, target)| target.map(|t| (name, t)))
    }
}

/// Validate and split an upstream `host:port` (or `[ipv6]:port`) endpoint string.
pub fn parse_host_port(addr: &str) -> Result<(&str, u16)> {
    let trimmed = addr.trim();
    if trimmed.is_empty() || trimmed != addr || trimmed.chars().any(char::is_whitespace) {
        return Err(Error::InvalidArgument(
            format!("invalid upstream endpoint `{addr}`: unexpected whitespace or empty").into(),
        ));
    }
    let (host, port_str) = if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((ipv6, after)) = rest.split_once(']') else {
            return Err(Error::InvalidArgument(
                format!("invalid IPv6 upstream endpoint `{addr}`: missing closing `]`").into(),
            ));
        };
        let Some(port_str) = after.strip_prefix(':') else {
            return Err(Error::InvalidArgument(
                format!("invalid IPv6 upstream endpoint `{addr}`: missing `:port`").into(),
            ));
        };
        if ipv6.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(Error::InvalidArgument(
                format!("invalid IPv6 address in upstream endpoint `{addr}`").into(),
            ));
        }
        (ipv6, port_str)
    } else {
        let Some((host, port_str)) = trimmed.rsplit_once(':') else {
            return Err(Error::InvalidArgument(
                format!("invalid upstream endpoint `{addr}`: expected `host:port`").into(),
            ));
        };
        if host.contains(':') {
            return Err(Error::InvalidArgument(
                format!("invalid upstream endpoint `{addr}`: wrap IPv6 addresses in `[...]`")
                    .into(),
            ));
        }
        (host, port_str)
    };
    if host.is_empty() {
        return Err(Error::InvalidArgument(
            format!("invalid upstream endpoint `{addr}`: empty host").into(),
        ));
    }
    let port: u16 = port_str.parse().map_err(|_| {
        Error::InvalidArgument(format!("invalid port in upstream endpoint `{addr}`").into())
    })?;
    if port == 0 {
        return Err(Error::InvalidArgument(
            format!("invalid upstream endpoint `{addr}`: port must be >= 1").into(),
        ));
    }
    Ok((host, port))
}

/// Returns true iff `host` (without brackets/port) is a loopback IP or `localhost`.
pub fn is_loopback_host(host: &str) -> bool {
    let bare = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if bare.eq_ignore_ascii_case("localhost") {
        return true;
    }
    bare.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Per-route request body size limits and upstream timeout budgets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RouteLimits {
    pub api_max_body_bytes: u64,
    pub streaming_max_body_bytes: u64,
    pub api_timeout_secs: u64,
    pub streaming_idle_timeout_secs: u64,
    pub connect_timeout_secs: u64,
    pub total_connect_timeout_secs: u64,
    pub h2_ping_interval_secs: u64,
    pub max_h2_streams: usize,
}

impl Default for RouteLimits {
    fn default() -> Self {
        Self {
            api_max_body_bytes: DEFAULT_API_MAX_BODY_BYTES,
            streaming_max_body_bytes: DEFAULT_STREAMING_MAX_BODY_BYTES,
            api_timeout_secs: DEFAULT_API_TIMEOUT_SECS,
            streaming_idle_timeout_secs: DEFAULT_STREAMING_TIMEOUT_SECS,
            connect_timeout_secs: DEFAULT_CONNECT_TIMEOUT_SECS,
            total_connect_timeout_secs: DEFAULT_TOTAL_CONNECT_TIMEOUT_SECS,
            h2_ping_interval_secs: DEFAULT_H2_PING_INTERVAL_SECS,
            max_h2_streams: DEFAULT_MAX_H2_STREAMS,
        }
    }
}

impl RouteLimits {
    pub fn max_body_bytes_for(&self, svc: UpstreamService) -> u64 {
        if svc.is_streaming_gateway() {
            self.streaming_max_body_bytes
        } else {
            self.api_max_body_bytes
        }
    }

    pub fn read_timeout_for(&self, svc: UpstreamService, is_sse: bool) -> Option<Duration> {
        if is_sse {
            None
        } else if svc.is_streaming_gateway() {
            Some(Duration::from_secs(self.streaming_idle_timeout_secs))
        } else {
            Some(Duration::from_secs(self.api_timeout_secs))
        }
    }

    pub fn write_timeout_for(&self, svc: UpstreamService) -> Duration {
        if svc.is_streaming_gateway() {
            Duration::from_secs(self.streaming_idle_timeout_secs)
        } else {
            Duration::from_secs(self.api_timeout_secs)
        }
    }
}

/// Complete `gamja-edge` configuration.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EdgeConfig {
    pub role: EdgeRole,
    pub bind: SocketAddr,
    pub metrics_bind: Option<SocketAddr>,
    pub downstream_tls: DownstreamTlsMode,
    /// Additional public host for the auto-generated downstream certificate, not a routing rule.
    pub downstream_public_host: Option<String>,
    /// Use HTTP/2 + mTLS to upstream gateways (true in production; false strictly for local
    /// loopback tests). The `PeerRole::Edge` client identity is enrolled with
    /// `gamja-controller` through `transport` bootstrap (`GAMJA_CONTROLLER` + join token or
    /// Kubernetes ServiceAccount JWT) and hot-rotated in memory; there are no cert file paths.
    pub upstream_tls: bool,
    pub router: RouterConfig,
    pub upstreams: UpstreamEndpoints,
    /// Optional IP CIDR allowlist enforced fail-closed (`403`) on `--role control`.
    pub control_allowed_cidrs: Vec<IpNet>,
    /// Restricted entry point for internal-only id-vault management on `--role control`
    /// (vault lifecycle, IdP directory/settings, IAM): gamja-id is dialed only for an effective
    /// client inside this list, and an empty list (the default) rejects it fail-closed (`403`).
    pub id_vault_admin_cidrs: Vec<IpNet>,
    /// Outer reverse-proxy CIDRs (e.g. Cilium Ingress) trusted to supply `X-Forwarded-*`.
    pub trusted_outer_cidrs: Vec<IpNet>,
    pub control_rate_limit_rps: f64,
    pub control_rate_limit_burst: f64,
    pub control_rate_limit_max_ips: usize,
    pub limits: RouteLimits,
    pub drain_timeout_seconds: u64,
    /// Multi-tenant TCP TLS front-door (`:5432` pgwire & `:6379` kvstore), strictly `--role data`.
    pub tcp: TcpFrontdoorConfig,
}

impl Default for EdgeConfig {
    fn default() -> Self {
        Self::for_role(EdgeRole::Data)
    }
}

impl EdgeConfig {
    pub fn for_role(role: EdgeRole) -> Self {
        let rl = RateLimitConfig::default();
        Self {
            role,
            bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), DEFAULT_EDGE_PORT),
            metrics_bind: Some(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                DEFAULT_METRICS_PORT,
            )),
            downstream_tls: DownstreamTlsMode::default(),
            downstream_public_host: None,
            upstream_tls: true,
            router: RouterConfig::unified_default(),
            upstreams: UpstreamEndpoints::default(),
            control_allowed_cidrs: Vec::new(),
            id_vault_admin_cidrs: Vec::new(),
            trusted_outer_cidrs: Vec::new(),
            control_rate_limit_rps: rl.requests_per_sec,
            control_rate_limit_burst: rl.burst,
            control_rate_limit_max_ips: rl.max_tracked_ips,
            limits: RouteLimits::default(),
            drain_timeout_seconds: 30,
            tcp: TcpFrontdoorConfig::default(),
        }
    }

    pub fn rate_limit_config(&self) -> RateLimitConfig {
        RateLimitConfig {
            requests_per_sec: self.control_rate_limit_rps,
            burst: self.control_rate_limit_burst,
            max_tracked_ips: self.control_rate_limit_max_ips,
        }
    }

    pub fn read(path: &Path, role_override: Option<EdgeRole>) -> Result<Self> {
        let raw = model::fs::read_text(path, MAX_CONFIG_BYTES)?;
        let mut cfg: Self = toml::from_str(&raw).map_err(|e| {
            Error::InvalidArgument(format!("invalid edge config {}: {e}", path.display()).into())
        })?;
        if let Some(role) = role_override {
            cfg.role = role;
        }
        cfg.apply_env(|k| std::env::var(k).ok())?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn from_env(role: EdgeRole) -> Result<Self> {
        let mut cfg = Self::for_role(role);
        cfg.apply_env(|k| std::env::var(k).ok())?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn apply_env<F>(&mut self, get: F) -> Result<()>
    where
        F: Fn(&str) -> Option<String>,
    {
        if let Some(v) = get(model::env::EDGE_BIND).filter(|s| !s.trim().is_empty()) {
            self.bind = v.trim().parse().map_err(|e| {
                Error::InvalidArgument(format!("invalid {}: {e}", model::env::EDGE_BIND).into())
            })?;
        }
        if let Some(v) = get(model::env::METRICS_BIND) {
            let trimmed = v.trim();
            self.metrics_bind = if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("off") {
                None
            } else {
                Some(trimmed.parse().map_err(|e| {
                    Error::InvalidArgument(
                        format!("invalid {}: {e}", model::env::METRICS_BIND).into(),
                    )
                })?)
            };
        }
        if let Some(v) = get(model::env::EDGE_TLS_MODE) {
            match v.trim().to_ascii_lowercase().as_str() {
                "plaintext" | "h2c" | "off" => {
                    self.downstream_tls = DownstreamTlsMode::Plaintext;
                }
                "tls" | "on" | "" => {
                    let cert = get(model::env::EDGE_TLS_CERT)
                        .filter(|s| !s.trim().is_empty())
                        .map(PathBuf::from);
                    let key = get(model::env::EDGE_TLS_KEY)
                        .filter(|s| !s.trim().is_empty())
                        .map(PathBuf::from);
                    let dir = get(model::env::EDGE_TLS_DIR)
                        .filter(|s| !s.trim().is_empty())
                        .map(PathBuf::from)
                        .unwrap_or_else(default_auto_tls_dir);
                    self.downstream_tls = DownstreamTlsMode::Tls {
                        cert_path: cert,
                        key_path: key,
                        auto_cert_dir: dir,
                    };
                }
                other => {
                    return Err(Error::InvalidArgument(
                        format!(
                            "invalid {} `{other}` (expected `tls` or `plaintext`)",
                            model::env::EDGE_TLS_MODE
                        )
                        .into(),
                    ));
                }
            }
        } else if let DownstreamTlsMode::Tls {
            cert_path,
            key_path,
            auto_cert_dir,
        } = &mut self.downstream_tls
        {
            if let Some(c) = get(model::env::EDGE_TLS_CERT).filter(|s| !s.trim().is_empty()) {
                *cert_path = Some(PathBuf::from(c));
            }
            if let Some(k) = get(model::env::EDGE_TLS_KEY).filter(|s| !s.trim().is_empty()) {
                *key_path = Some(PathBuf::from(k));
            }
            if let Some(d) = get(model::env::EDGE_TLS_DIR).filter(|s| !s.trim().is_empty()) {
                *auto_cert_dir = PathBuf::from(d);
            }
        }
        if let Some(v) = get(model::env::EDGE_PUBLIC_HOST).filter(|s| !s.trim().is_empty()) {
            self.downstream_public_host = Some(v.trim().to_owned());
        }
        if let Some(raw) = get(model::env::EDGE_UPSTREAM_TLS).filter(|s| !s.trim().is_empty()) {
            self.upstream_tls = parse_bool_env(&raw)?;
        }
        if let Some(v) = get(model::env::EDGE_CONTROL_ALLOWED_CIDRS) {
            self.control_allowed_cidrs =
                parse_cidr_list(model::env::EDGE_CONTROL_ALLOWED_CIDRS, &v)?;
        }
        if let Some(v) = get(model::env::EDGE_ID_VAULT_ADMIN_CIDRS) {
            self.id_vault_admin_cidrs = parse_cidr_list(model::env::EDGE_ID_VAULT_ADMIN_CIDRS, &v)?;
        }
        if let Some(v) = get(model::env::EDGE_TRUSTED_OUTER_CIDRS) {
            self.trusted_outer_cidrs = parse_cidr_list(model::env::EDGE_TRUSTED_OUTER_CIDRS, &v)?;
        }
        if let Some(v) = get(model::env::EDGE_ADMIN_CONSOLE_HOST).filter(|s| !s.trim().is_empty()) {
            self.router.admin_console_host = Some(v.trim().to_owned());
        }
        if let Some(v) = get(model::env::EDGE_KVSTORE_UPSTREAM).filter(|s| !s.trim().is_empty()) {
            self.upstreams.gw_kvstore = Some(UpstreamTarget::new(v.trim(), "gamja-gw-kvstore"));
            self.router.kvstore_enabled = true;
        }
        self.tcp.apply_env(&get)?;
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        if self.bind.port() == FORBIDDEN_NFS_PORT {
            return Err(Error::InvalidArgument(
                "bind port 2049 (NFS) is permanently forbidden on gamja-edge".into(),
            ));
        }
        if self
            .metrics_bind
            .is_some_and(|m| m.port() == FORBIDDEN_NFS_PORT)
        {
            return Err(Error::InvalidArgument(
                "metrics_bind port 2049 (NFS) is permanently forbidden on gamja-edge".into(),
            ));
        }
        check_distinct_port(self.bind, self.metrics_bind, "metrics_bind")?;
        if self.limits.max_h2_streams == 0 {
            return Err(Error::InvalidArgument(
                "limits.max_h2_streams must be >= 1".into(),
            ));
        }
        if self.limits.api_max_body_bytes == 0 || self.limits.streaming_max_body_bytes == 0 {
            return Err(Error::InvalidArgument(
                "limits.*_max_body_bytes must be >= 1".into(),
            ));
        }
        if self.limits.connect_timeout_secs == 0 || self.limits.total_connect_timeout_secs == 0 {
            return Err(Error::InvalidArgument(
                "limits connect timeouts must be >= 1s".into(),
            ));
        }
        if self.router.kvstore_enabled && self.upstreams.gw_kvstore.is_none() {
            return Err(Error::InvalidArgument(
                "router.kvstore_enabled=true requires upstreams.gw_kvstore".into(),
            ));
        }
        if self.router.rdb_mgmt_enabled && self.upstreams.gw_rdb_mgmt.is_none() {
            return Err(Error::InvalidArgument(
                "router.rdb_mgmt_enabled=true requires upstreams.gw_rdb_mgmt".into(),
            ));
        }
        if let DownstreamTlsMode::Tls {
            cert_path,
            key_path,
            ..
        } = &self.downstream_tls
            && cert_path.is_some() != key_path.is_some()
        {
            return Err(Error::InvalidArgument(
                "both downstream TLS cert_path and key_path must be set together".into(),
            ));
        }
        if let Some(host) = &self.downstream_public_host {
            pki::tls::parse_server_name(host)?;
        }
        for (name, target) in self.upstreams.iter_configured() {
            let (host, port) = parse_host_port(&target.addr)?;
            if port == FORBIDDEN_NFS_PORT {
                return Err(Error::InvalidArgument(
                    format!(
                        "upstream `{name}` targets forbidden NFS port 2049 (`{}`)",
                        target.addr
                    )
                    .into(),
                ));
            }
            if self.upstream_tls && target.sni.trim().is_empty() {
                return Err(Error::InvalidArgument(
                    format!("upstream `{name}` requires a non-empty SNI when upstream_tls=true")
                        .into(),
                ));
            }
            if !self.upstream_tls && !is_loopback_host(host) {
                return Err(Error::InvalidArgument(
                    format!(
                        "upstream_tls=false is restricted to loopback endpoints, but `{name}` targets `{}`",
                        target.addr
                    )
                    .into(),
                ));
            }
        }
        self.tcp.validate(
            self.role,
            self.bind,
            self.metrics_bind,
            &self.downstream_tls,
            self.upstream_tls,
        )?;
        Ok(())
    }

    /// Collect all configured DNS hostnames for downstream self-signed cert SANs.
    pub fn configured_dns_sans(&self) -> Vec<String> {
        let r = &self.router;
        let mut sans: Vec<String> = [
            &r.admin_console_host,
            &r.kvstore_host,
            &r.console_host,
            &r.s3_host,
            &r.registry_host,
            &r.webdav_host,
            &r.table_host,
            &r.sqs_host,
            &r.function_host,
            &r.rdb_data_host,
            &r.id_vault_host,
        ]
        .into_iter()
        .flatten()
        .map(|h| crate::router::strip_host_port(h).to_string())
        .collect();
        sans.extend(self.downstream_public_host.iter().cloned());
        sans.extend(self.tcp.configured_sni_hosts());
        sans
    }
}

fn parse_cidr_list(name: &str, raw: &str) -> Result<Vec<IpNet>> {
    let mut out = Vec::new();
    for item in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let net: IpNet = item.parse().map_err(|e| {
            Error::InvalidArgument(format!("invalid CIDR `{item}` in {name}: {e}").into())
        })?;
        out.push(net);
    }
    Ok(out)
}

