#![forbid(unsafe_code)]
//! Configuration schema and fail-closed validation for the multi-tenant TCP TLS front-door
//! (`:5432` PostgreSQL `pgwire` and `:6379` Valkey/Redis `kvstore`).
//!
//! Zero NFS (`:2049`) configuration fields or listener support exist anywhere in this module.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use gateway_kit::defaults::check_distinct_port;
use model::{Error, Result};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

use crate::config::{DownstreamTlsMode, UpstreamTarget, parse_host_port};
use crate::router::EdgeRole;

pub const DEFAULT_PGWIRE_PORT: u16 = 5432;
pub const DEFAULT_KVSTORE_TCP_PORT: u16 = 6379;
pub const FORBIDDEN_NFS_PORT: u16 = 2049;
pub const DEFAULT_MAX_TCP_CONNECTIONS: usize = 1_024;
pub const DEFAULT_MAX_CONNS_PER_IP: usize = 64;
pub const DEFAULT_PREAUTH_TIMEOUT_MS: u64 = 5_000;
pub const DEFAULT_TCP_CONNECT_TIMEOUT_MS: u64 = 3_000;
pub const TCP_COPY_BUFFER_BYTES: usize = 16 * 1024;

/// Wire protocol handled by a TCP TLS front-door listener.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpProtocol {
    /// `:5432` PostgreSQL v3 `SSLRequest` STARTTLS + PG17 direct TLS -> upstream `SSLRequest` + mTLS.
    Pgwire,
    /// `:6379` Valkey/Redis RESP2/RESP3 direct TLS + SNI -> upstream direct mTLS.
    Kvstore,
}

impl TcpProtocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pgwire => "pgwire",
            Self::Kvstore => "kvstore",
        }
    }
}

/// Canonical SNI keys are sealed at construction for both TOML and Rust callers.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "BTreeMap<String, UpstreamTarget>")]
pub struct SniRoutes(BTreeMap<String, UpstreamTarget>);

impl TryFrom<BTreeMap<String, UpstreamTarget>> for SniRoutes {
    type Error = Error;

    fn try_from(routes: BTreeMap<String, UpstreamTarget>) -> Result<Self> {
        let mut index = BTreeMap::new();
        for (mut name, target) in routes {
            if name.is_empty() || name.chars().any(char::is_whitespace) {
                return Err(Error::InvalidArgument(
                    format!("sni_routes contains invalid SNI key `{name}`").into(),
                ));
            }
            name.make_ascii_lowercase();
            match index.entry(name) {
                std::collections::btree_map::Entry::Vacant(entry) => {
                    entry.insert(target);
                }
                std::collections::btree_map::Entry::Occupied(entry) => {
                    return Err(Error::InvalidArgument(
                        format!("duplicate SNI route `{}`", entry.key()).into(),
                    ));
                }
            }
        }
        Ok(Self(index))
    }
}

/// Configuration for a single TCP TLS front-door listener (`:5432` or `:6379`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TcpListenerConfig {
    pub bind: SocketAddr,
    pub default_upstream: UpstreamTarget,
    /// Optional multi-tenant SNI -> upstream routing map (lowercase hostname keys).
    ///
    /// When empty, single-cluster mode routes all valid TLS handshakes to `default_upstream`.
    /// When non-empty, strict multi-tenant mode rejects missing or unknown SNI fail-closed.
    #[serde(default)]
    pub sni_routes: SniRoutes,
}

impl TcpListenerConfig {
    pub fn new(bind: SocketAddr, default_upstream: UpstreamTarget) -> Self {
        Self {
            bind,
            default_upstream,
            sni_routes: SniRoutes::default(),
        }
    }

    /// Resolve the upstream target for an optional TLS SNI hostname.
    ///
    /// Returns `None` (fail-closed) when strict multi-tenant `sni_routes` is configured and
    /// the client provided no SNI or an unrecognized SNI.
    pub fn resolve_upstream(&self, sni: Option<&str>) -> Option<&UpstreamTarget> {
        if self.sni_routes.0.is_empty() {
            return Some(&self.default_upstream);
        }
        let requested = sni?.trim().to_ascii_lowercase();
        if requested.is_empty() {
            return None;
        }
        self.sni_routes.0.get(&requested)
    }
}

/// Multi-tenant TCP TLS front-door configuration mounted strictly under `--role data`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TcpFrontdoorConfig {
    pub pgwire: Option<TcpListenerConfig>,
    pub kvstore: Option<TcpListenerConfig>,
    pub max_tcp_connections: usize,
    pub max_conns_per_ip: usize,
    pub preauth_timeout_ms: u64,
    pub connect_timeout_ms: u64,
    /// Optional dedicated external TLS certificate/key for TCP front-door listeners.
    /// When omitted, reuses `EdgeConfig::downstream_tls` (must be `DownstreamTlsMode::Tls`).
    pub tls_cert_path: Option<PathBuf>,
    pub tls_key_path: Option<PathBuf>,
}

impl Default for TcpFrontdoorConfig {
    fn default() -> Self {
        Self {
            pgwire: None,
            kvstore: None,
            max_tcp_connections: DEFAULT_MAX_TCP_CONNECTIONS,
            max_conns_per_ip: DEFAULT_MAX_CONNS_PER_IP,
            preauth_timeout_ms: DEFAULT_PREAUTH_TIMEOUT_MS,
            connect_timeout_ms: DEFAULT_TCP_CONNECT_TIMEOUT_MS,
            tls_cert_path: None,
            tls_key_path: None,
        }
    }
}

impl TcpFrontdoorConfig {
    pub fn is_enabled(&self) -> bool {
        self.pgwire.is_some() || self.kvstore.is_some()
    }

    pub fn preauth_timeout(&self) -> Duration {
        Duration::from_millis(self.preauth_timeout_ms)
    }

    pub fn connect_timeout(&self) -> Duration {
        Duration::from_millis(self.connect_timeout_ms)
    }

    pub fn configured_sni_hosts(&self) -> Vec<String> {
        let mut hosts = Vec::new();
        for listener in [&self.pgwire, &self.kvstore].into_iter().flatten() {
            hosts.extend(listener.sni_routes.0.keys().cloned());
        }
        hosts
    }

    pub fn apply_env<F>(&mut self, get: &F) -> Result<()>
    where
        F: Fn(&str) -> Option<String>,
    {
        for forbidden in [model::env::EDGE_NFS_BIND, model::env::EDGE_NFS_UPSTREAM] {
            if get(forbidden).is_some_and(|v| !v.trim().is_empty()) {
                return Err(Error::InvalidArgument(
                    format!("NFS (:2049) is permanently forbidden on gamja-edge ({forbidden})")
                        .into(),
                ));
            }
        }
        apply_listener_env(
            &mut self.pgwire,
            get,
            model::env::EDGE_PGWIRE_BIND,
            model::env::EDGE_PGWIRE_UPSTREAM,
            "gamja-gw-rdb:5432",
            "gamja-gw-rdb",
        )?;
        apply_listener_env(
            &mut self.kvstore,
            get,
            model::env::EDGE_KVSTORE_TCP_BIND,
            model::env::EDGE_KVSTORE_TCP_UPSTREAM,
            "gamja-gw-kvstore:6379",
            "gamja-gw-kvstore",
        )?;
        if let Some(v) = get(model::env::EDGE_MAX_TCP_CONNECTIONS).filter(|s| !s.trim().is_empty())
        {
            self.max_tcp_connections = v.trim().parse().map_err(|e| {
                Error::InvalidArgument(
                    format!("invalid {}: {e}", model::env::EDGE_MAX_TCP_CONNECTIONS).into(),
                )
            })?;
        }
        if let Some(v) = get(model::env::EDGE_MAX_CONNS_PER_IP).filter(|s| !s.trim().is_empty()) {
            self.max_conns_per_ip = v.trim().parse().map_err(|e| {
                Error::InvalidArgument(
                    format!("invalid {}: {e}", model::env::EDGE_MAX_CONNS_PER_IP).into(),
                )
            })?;
        }
        if let Some(v) =
            get(model::env::EDGE_TCP_PREAUTH_TIMEOUT_MS).filter(|s| !s.trim().is_empty())
        {
            self.preauth_timeout_ms = v.trim().parse().map_err(|e| {
                Error::InvalidArgument(
                    format!("invalid {}: {e}", model::env::EDGE_TCP_PREAUTH_TIMEOUT_MS).into(),
                )
            })?;
        }
        if let Some(v) =
            get(model::env::EDGE_TCP_CONNECT_TIMEOUT_MS).filter(|s| !s.trim().is_empty())
        {
            self.connect_timeout_ms = v.trim().parse().map_err(|e| {
                Error::InvalidArgument(
                    format!("invalid {}: {e}", model::env::EDGE_TCP_CONNECT_TIMEOUT_MS).into(),
                )
            })?;
        }
        Ok(())
    }

    pub fn validate(
        &self,
        role: EdgeRole,
        http_bind: SocketAddr,
        metrics_bind: Option<SocketAddr>,
        downstream_tls: &DownstreamTlsMode,
        upstream_tls: bool,
    ) -> Result<()> {
        if self.is_enabled() && role != EdgeRole::Data {
            return Err(Error::InvalidArgument(
                "TCP data front-door listeners are forbidden under --role control (requires --role data)"
                    .into(),
            ));
        }
        if self.max_tcp_connections == 0
            || self.max_tcp_connections > tokio::sync::Semaphore::MAX_PERMITS
        {
            return Err(Error::InvalidArgument(
                format!(
                    "tcp.max_tcp_connections must be in 1..={}",
                    tokio::sync::Semaphore::MAX_PERMITS
                )
                .into(),
            ));
        }
        if self.max_conns_per_ip == 0 {
            return Err(Error::InvalidArgument(
                "tcp.max_conns_per_ip must be >= 1".into(),
            ));
        }
        if self.preauth_timeout_ms == 0 || self.connect_timeout_ms == 0 {
            return Err(Error::InvalidArgument(
                "tcp.preauth_timeout_ms and tcp.connect_timeout_ms must be >= 1".into(),
            ));
        }
        if self.tls_cert_path.is_some() != self.tls_key_path.is_some() {
            return Err(Error::InvalidArgument(
                "both tcp.tls_cert_path and tcp.tls_key_path must be set together".into(),
            ));
        }
        if self.is_enabled()
            && matches!(downstream_tls, DownstreamTlsMode::Plaintext)
            && self.tls_cert_path.is_none()
        {
            return Err(Error::InvalidArgument(
                "TCP front-door requires external TLS (set downstream_tls=tls or tcp.tls_cert_path/tls_key_path)"
                    .into(),
            ));
        }
        if self.is_enabled() && !upstream_tls {
            return Err(Error::InvalidArgument(
                "TCP front-door requires upstream_tls=true (plaintext TCP upstreams are forbidden)"
                    .into(),
            ));
        }
        if let Some(pg) = &self.pgwire {
            validate_listener("tcp.pgwire", pg, http_bind, metrics_bind)?;
        }
        if let Some(kv) = &self.kvstore {
            validate_listener("tcp.kvstore", kv, http_bind, metrics_bind)?;
        }
        if let (Some(pg), Some(kv)) = (&self.pgwire, &self.kvstore) {
            check_distinct_port(pg.bind, Some(kv.bind), "tcp.kvstore.bind")?;
        }
        Ok(())
    }
}

fn apply_listener_env<F>(
    slot: &mut Option<TcpListenerConfig>,
    get: &F,
    bind_var: &str,
    upstream_var: &str,
    default_upstream_addr: &str,
    default_sni: &str,
) -> Result<()>
where
    F: Fn(&str) -> Option<String>,
{
    let bind_override = get(bind_var)
        .filter(|s| !s.trim().is_empty())
        .map(|raw| {
            raw.trim()
                .parse::<SocketAddr>()
                .map_err(|e| Error::InvalidArgument(format!("invalid {bind_var}: {e}").into()))
        })
        .transpose()?;
    let upstream_override = get(upstream_var)
        .filter(|s| !s.trim().is_empty())
        .map(|raw| UpstreamTarget::new(raw.trim(), default_sni));

    match (slot.as_mut(), bind_override, upstream_override) {
        (Some(existing), bind_opt, upstream_opt) => {
            if let Some(bind) = bind_opt {
                existing.bind = bind;
            }
            if let Some(upstream) = upstream_opt {
                existing.default_upstream = upstream;
            }
        }
        (None, Some(bind), upstream_opt) => {
            let upstream = upstream_opt
                .unwrap_or_else(|| UpstreamTarget::new(default_upstream_addr, default_sni));
            *slot = Some(TcpListenerConfig::new(bind, upstream));
        }
        (None, None, _) => {}
    }
    Ok(())
}

fn validate_listener(
    label: &'static str,
    cfg: &TcpListenerConfig,
    http_bind: SocketAddr,
    metrics_bind: Option<SocketAddr>,
) -> Result<()> {
    if cfg.bind.port() == FORBIDDEN_NFS_PORT {
        return Err(Error::InvalidArgument(
            format!("{label}.bind port 2049 (NFS) is permanently forbidden on gamja-edge").into(),
        ));
    }
    check_distinct_port(http_bind, Some(cfg.bind), label)?;
    if let Some(metrics) = metrics_bind {
        check_distinct_port(metrics, Some(cfg.bind), label)?;
    }
    validate_tcp_target(&format!("{label}.default_upstream"), &cfg.default_upstream)?;
    for (sni, target) in &cfg.sni_routes.0 {
        validate_tcp_target(&format!("{label}.sni_routes[{sni}]"), target)?;
    }
    Ok(())
}

fn validate_tcp_target(label: &str, target: &UpstreamTarget) -> Result<()> {
    let (_host, port) = parse_host_port(&target.addr)?;
    if port == FORBIDDEN_NFS_PORT {
        return Err(Error::InvalidArgument(
            format!(
                "{label} targets forbidden NFS port 2049 (`{}`)",
                target.addr
            )
            .into(),
        ));
    }
    if target.sni.trim().is_empty() {
        return Err(Error::InvalidArgument(
            format!("{label} requires a non-empty SNI for cluster mTLS").into(),
        ));
    }
    Ok(())
}

/// Bounded per-IP active TCP connection tracker with RAII slot release.
pub struct PerIpTracker {
    max_per_ip: usize,
    counts: Mutex<HashMap<IpAddr, usize>>,
}

impl PerIpTracker {
    pub fn new(max_per_ip: usize) -> Arc<Self> {
        Arc::new(Self {
            max_per_ip: max_per_ip.max(1),
            counts: Mutex::new(HashMap::new()),
        })
    }

    /// Attempt to reserve a connection slot for `ip`; returns `None` when capped.
    pub fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Option<PerIpGuard> {
        let mut map = self.counts.lock();
        let entry = map.entry(ip).or_insert(0);
        if *entry >= self.max_per_ip {
            if *entry == 0 {
                map.remove(&ip);
            }
            return None;
        }
        *entry += 1;
        Some(PerIpGuard {
            tracker: Arc::clone(self),
            ip,
        })
    }

    pub fn active_for(&self, ip: IpAddr) -> usize {
        self.counts.lock().get(&ip).copied().unwrap_or(0)
    }

    pub fn tracked_ips(&self) -> usize {
        self.counts.lock().len()
    }
}

/// RAII drop guard that unconditionally releases a per-IP connection slot.
pub struct PerIpGuard {
    tracker: Arc<PerIpTracker>,
    ip: IpAddr,
}

impl Drop for PerIpGuard {
    fn drop(&mut self) {
        let mut map = self.tracker.counts.lock();
        if let Some(count) = map.get_mut(&self.ip) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                map.remove(&self.ip);
            }
        }
    }
}
