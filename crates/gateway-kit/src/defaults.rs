//! Shared daemon configuration defaults, port checks,
//! and declarative environment-override helpers (`EnvReader`).

use model::{Error, Result, env};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    str::FromStr,
};
use transport::{BootstrapConfig, BootstrapSettings};

#[path = "defaults/edge_origin.rs"]
mod edge_origin;

/// Default Prometheus metrics / health-probe port (`127.0.0.1:9090`).
pub const DEFAULT_METRICS_PORT: u16 = 9090;

/// Construct an IPv4 loopback [`SocketAddr`] on `port`.
pub const fn loopback_addr(port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
}

/// Default `:9090` loopback metrics/probe bind address shared across all Gamja daemons.
pub const fn default_metrics_bind() -> Option<SocketAddr> {
    Some(loopback_addr(DEFAULT_METRICS_PORT))
}

/// Default graceful drain timeout in seconds (`30`).
pub const fn default_drain_secs() -> u64 {
    30
}

/// Default initial agent readiness wait timeout in seconds (`30`).
pub const fn default_agent_wait_secs() -> u64 {
    30
}

/// Default per-request timeout in seconds (`30`).
pub const fn default_timeout_secs() -> u64 {
    30
}

/// Default authorization security-sync staleness threshold in seconds (`120`).
pub use model::DEFAULT_SECURITY_MAX_STALENESS_SECS;

/// Default authorization security-sync staleness threshold in seconds (`120`).
pub const fn default_security_max_staleness_secs() -> u64 {
    DEFAULT_SECURITY_MAX_STALENESS_SECS
}

/// Default maximum concurrent connections (`64`).
pub const fn default_connections() -> usize {
    64
}

/// Default worker / blocking-thread pool size (`4`).
pub const fn default_workers() -> usize {
    4
}

pub use contracts::serde_defaults::{default_public_origin, default_true};

/// Default advertised NFS share host (`localhost`).
pub fn default_nfs_host() -> String {
    "localhost".to_owned()
}

/// Default advertised NFS port (`2049`).
pub const fn default_nfs_port() -> u16 {
    2049
}

/// Default streaming body chunk buffer size in bytes (`64 KiB`).
pub const fn default_stream_bytes() -> usize {
    64 * 1024
}

/// Default streaming body buffer count (`2`).
pub const fn default_stream_count() -> usize {
    2
}

/// Default upload/staging spool ceiling in bytes (`16 GiB`).
pub const fn default_spool_bytes() -> u64 {
    16 * 1024 * 1024 * 1024
}

/// Resolve `path` relative to `base` when `path` is not already absolute.
pub fn resolve_relative_path(base: &Path, path: &mut PathBuf) {
    if !path.is_absolute() {
        *path = base.join(&*path);
    }
}

/// Reject configurations where `bind` and `metrics_bind` collide on the same IP/port.
pub fn check_distinct_port(
    bind: SocketAddr,
    metrics_bind: Option<SocketAddr>,
    err_msg: &'static str,
) -> Result<()> {
    if let Some(metrics) = metrics_bind
        && metrics.port() != 0
        && bind.port() != 0
        && metrics.port() == bind.port()
        && (metrics.ip() == bind.ip()
            || metrics.ip().is_unspecified()
            || bind.ip().is_unspecified())
    {
        return Err(Error::InvalidArgument(err_msg.into()));
    }
    Ok(())
}

/// Parse standard boolean env values (`1|true|yes|on` / `0|false|no|off`, case-insensitive).
pub fn parse_bool_env(raw: &str) -> Result<bool> {
    env::parse_bool(raw).ok_or_else(|| Error::InvalidArgument("invalid boolean env value".into()))
}

pub use model::text::split_csv as split_csv_entries;

/// Declarative environment-variable reader for daemon configuration structs.
pub struct EnvReader<F> {
    get: F,
}

impl<F> EnvReader<F>
where
    F: Fn(&str) -> Option<String>,
{
    /// Wrap an environment lookup closure (`|k| std::env::var(k).ok()` or test mock).
    pub fn new(get: F) -> Self {
        Self { get }
    }

    /// Access the underlying lookup closure (e.g. for `BootstrapConfig::from_env_with`).
    pub fn getter(&self) -> &F {
        &self.get
    }

    /// Read a trimmed non-empty value for `key`.
    pub fn get(&self, key: &str) -> Option<String> {
        (self.get)(key)
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
    }

    /// Read the first trimmed non-empty value among `keys`.
    pub fn get_any(&self, keys: &[&str]) -> Option<String> {
        keys.iter().find_map(|key| self.get(key))
    }

    /// Return `true` if `key` has a trimmed non-empty value.
    pub fn has(&self, key: &str) -> bool {
        self.get(key).is_some()
    }

    /// Return `true` if any key in `keys` has a trimmed non-empty value.
    pub fn has_any(&self, keys: &[&str]) -> bool {
        keys.iter().any(|key| self.has(key))
    }

    /// Overwrite `*target` when `key` is non-empty.
    pub fn set_str(&self, key: &str, target: &mut String) {
        if let Some(v) = self.get(key) {
            *target = v;
        }
    }

    /// Overwrite `*target` with the first non-empty key in `keys`.
    pub fn set_str_any(&self, keys: &[&str], target: &mut String) {
        if let Some(v) = self.get_any(keys) {
            *target = v;
        }
    }

    /// Overwrite `*target = Some(v)` when `key` is non-empty.
    pub fn set_opt_str(&self, key: &str, target: &mut Option<String>) {
        if let Some(v) = self.get(key) {
            *target = Some(v);
        }
    }

    /// Overwrite `*target = Some(PathBuf::from(v))` when `key` is non-empty.
    pub fn set_opt_path(&self, key: &str, target: &mut Option<PathBuf>) {
        if let Some(v) = self.get(key) {
            *target = Some(PathBuf::from(v));
        }
    }

    /// Parse `key` via [`FromStr`], mapping parse failure to `Error::invalid_input(err_msg, e)`.
    pub fn parse<T>(&self, key: &str, err_msg: &'static str) -> Result<Option<T>>
    where
        T: FromStr,
        T::Err: std::fmt::Display,
    {
        self.get(key)
            .map(|v| v.parse::<T>().map_err(|e| Error::invalid_input(err_msg, e)))
            .transpose()
    }

    /// Parse and assign `*target` when `key` is non-empty.
    pub fn set_parsed<T>(&self, key: &str, target: &mut T, err_msg: &'static str) -> Result<()>
    where
        T: FromStr,
        T::Err: std::fmt::Display,
    {
        if let Some(val) = self.parse(key, err_msg)? {
            *target = val;
        }
        Ok(())
    }

    /// Parse and assign a boolean env override when `key` is non-empty.
    pub fn set_bool(&self, key: &str, target: &mut bool) -> Result<()> {
        if let Some(v) = self.get(key) {
            *target = parse_bool_env(&v)?;
        }
        Ok(())
    }

    /// Parse an optional boolean env override.
    pub fn get_bool(&self, key: &str) -> Result<Option<bool>> {
        self.get(key).as_deref().map(parse_bool_env).transpose()
    }

    /// Parse comma-separated trimmed entries into `*target` when `key` is non-empty.
    pub fn set_csv(&self, key: &str, target: &mut Vec<String>) {
        if let Some(v) = self.get(key) {
            *target = split_csv_entries(&v);
        }
    }

    /// Parse `GAMJA_METRICS_BIND` supporting `"off" | "none" | "disabled"` -> `None`.
    pub fn set_metrics_bind(&self, target: &mut Option<SocketAddr>) -> Result<()> {
        if let Some(v) = self.get(env::METRICS_BIND) {
            *target = if matches!(v.as_str(), "off" | "none" | "disabled") {
                None
            } else {
                Some(
                    v.parse()
                        .map_err(|_| Error::InvalidArgument("invalid GAMJA_METRICS_BIND".into()))?,
                )
            };
        }
        Ok(())
    }

    /// Apply `GAMJA_DRAIN_TIMEOUT_SECS` and `GAMJA_AGENT_WAIT_SECS` overrides.
    pub fn apply_drain_and_agent_wait(
        &self,
        drain_timeout_seconds: &mut u64,
        agent_wait_seconds: &mut u64,
    ) -> Result<()> {
        self.set_parsed(
            env::DRAIN_TIMEOUT_SECS,
            drain_timeout_seconds,
            "invalid GAMJA_DRAIN_TIMEOUT_SECS",
        )?;
        self.set_parsed(
            env::AGENT_WAIT_SECS,
            agent_wait_seconds,
            "invalid GAMJA_AGENT_WAIT_SECS",
        )
    }

    /// Apply `GAMJA_CONTROLLER` / `GAMJA_AGENT` bootstrap override into `bootstrap` when present,
    /// then `GAMJA_CERT_DNS` / `GAMJA_CERT_IPS` leaf SAN overrides onto file-based settings.
    pub fn apply_bootstrap_settings(
        &self,
        bootstrap: &mut Option<BootstrapSettings>,
    ) -> Result<()> {
        if self.has_any(&[env::CONTROLLER, env::AGENT]) {
            let boot = BootstrapConfig::from_env_with(&self.get)?;
            *bootstrap = Some(BootstrapSettings::from(boot));
        }
        if let Some(boot) = bootstrap.as_mut() {
            if let Some(raw) = (self.get)(env::CERT_DNS) {
                boot.cert_dns = model::text::split_csv(&raw);
            }
            if let Some(raw) = (self.get)(env::CERT_IPS) {
                boot.cert_ips = model::text::split_csv(&raw);
            }
        }
        Ok(())
    }

    /// Apply `GAMJA_SECURITY_MAX_STALENESS_SECS` override into `max_staleness_secs`.
    pub fn apply_security_staleness(&self, max_staleness_secs: &mut u64) -> Result<()> {
        self.set_parsed(
            env::SECURITY_MAX_STALENESS_SECS,
            max_staleness_secs,
            "invalid GAMJA_SECURITY_MAX_STALENESS_SECS",
        )
    }

    /// Apply `GAMJA_AUTHZ_BOOTSTRAP_FILE` and `GAMJA_SECURITY_MAX_STALENESS_SECS` overrides.
    pub fn apply_authz_env(
        &self,
        bootstrap_file: &mut Option<PathBuf>,
        max_staleness_secs: &mut u64,
    ) -> Result<()> {
        self.set_opt_path(env::AUTHZ_BOOTSTRAP_FILE, bootstrap_file);
        self.apply_security_staleness(max_staleness_secs)
    }

    /// Apply canonical `GAMJA_PREAUTH_*`, `GAMJA_CP_*`, and `GAMJA_DP_*` plane-isolation overrides.
    pub fn apply_plane_isolation(
        &self,
        target: &mut Option<crate::config::PlaneIsolationLimitsWire>,
    ) -> Result<()> {
        let mut wire = target.unwrap_or_default();
        let mut changed = false;
        for (slot, max_conc, rps, burst) in [
            (
                &mut wire.preauth,
                env::PREAUTH_MAX_CONCURRENT,
                env::PREAUTH_RATE_LIMIT_RPS,
                env::PREAUTH_BURST,
            ),
            (
                &mut wire.control,
                env::CP_MAX_CONCURRENT,
                env::CP_RATE_LIMIT_RPS,
                env::CP_BURST,
            ),
            (
                &mut wire.data,
                env::DP_MAX_CONCURRENT,
                env::DP_RATE_LIMIT_RPS,
                env::DP_BURST,
            ),
        ] {
            let mut b = slot.unwrap_or_default();
            let mut c = false;
            if let Some(v) = crate::config::parse_env(self, max_conc, None)? {
                b.max_concurrent = Some(v);
                c = true;
            }
            if let Some(v) = crate::config::parse_env(self, rps, None)? {
                b.rate_limit_rps = Some(v);
                c = true;
            }
            if let Some(v) = crate::config::parse_env(self, burst, None)? {
                b.burst = Some(v);
                c = true;
            }
            if c {
                *slot = Some(b);
                changed = true;
            }
        }
        if changed {
            *target = Some(wire);
        }
        Ok(())
    }
}

/// Apply ordered typed environment-variable bindings onto `target` via [`EnvReader`].
#[macro_export]
macro_rules! bind_env {
    ($target:expr, $env:expr; $($items:tt)*) => {{
        let __t = &mut *$target;
        let __e: &$crate::EnvReader<_> = $env;
        $crate::bind_env!(@step __t, __e; $($items)*);
    }};
    (@step $t:ident, $e:ident;) => {};
    (@step $t:ident, $e:ident; str $k:expr => $($f:ident).+ , $($r:tt)*) => {
        $e.set_str($k, &mut $t.$($f).+);
        $crate::bind_env!(@step $t, $e; $($r)*);
    };
    (@step $t:ident, $e:ident; str_any [$($k:expr),+ $(,)?] => $($f:ident).+ , $($r:tt)*) => {
        $e.set_str_any(&[$($k),+], &mut $t.$($f).+);
        $crate::bind_env!(@step $t, $e; $($r)*);
    };
    (@step $t:ident, $e:ident; opt_str $k:expr => $($f:ident).+ , $($r:tt)*) => {
        $e.set_opt_str($k, &mut $t.$($f).+);
        $crate::bind_env!(@step $t, $e; $($r)*);
    };
    (@step $t:ident, $e:ident; opt_path $k:expr => $($f:ident).+ , $($r:tt)*) => {
        $e.set_opt_path($k, &mut $t.$($f).+);
        $crate::bind_env!(@step $t, $e; $($r)*);
    };
    (@step $t:ident, $e:ident; csv_paths $k:expr => $($f:ident).+ , $($r:tt)*) => {
        if let Some(v) = $e.get($k) {
            $t.$($f).+ = $crate::split_csv_entries(&v).into_iter().map(::std::path::PathBuf::from).collect();
        }
        $crate::bind_env!(@step $t, $e; $($r)*);
    };
    (@step $t:ident, $e:ident; bool $k:expr => $($f:ident).+ , $($r:tt)*) => {
        $e.set_bool($k, &mut $t.$($f).+)?;
        $crate::bind_env!(@step $t, $e; $($r)*);
    };
    (@step $t:ident, $e:ident; parse $k:expr => $($f:ident).+ $(: $err:literal)? , $($r:tt)*) => {
        if let Some(v) = $crate::config::parse_env($e, $k, $crate::bind_env!(@err $($err)?))? {
            $t.$($f).+ = v;
        }
        $crate::bind_env!(@step $t, $e; $($r)*);
    };
    (@step $t:ident, $e:ident; opt_parse $k:expr => $($f:ident).+ $(: $err:literal)? , $($r:tt)*) => {
        if let Some(v) = $crate::config::parse_env($e, $k, $crate::bind_env!(@err $($err)?))? {
            $t.$($f).+ = Some(v);
        }
        $crate::bind_env!(@step $t, $e; $($r)*);
    };
    (@step $t:ident, $e:ident; metrics_bind => $($f:ident).+ , $($r:tt)*) => {
        $e.set_metrics_bind(&mut $t.$($f).+)?;
        $crate::bind_env!(@step $t, $e; $($r)*);
    };
    (@step $t:ident, $e:ident; |$c:ident, $ev:ident| $body:block , $($r:tt)*) => {
        { let ($c, $ev) = (&mut *$t, $e); $body }
        $crate::bind_env!(@step $t, $e; $($r)*);
    };
    (@err) => { None };
    (@err $msg:literal) => { Some($msg) };
}
