use crate::{
    EnvReader, PlaneIsolationLimits, PlaneIsolationLimitsWire, check_distinct_port,
    default_agent_wait_secs, default_drain_secs, default_metrics_bind,
};
use model::{Error, Result, env};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use transport::{BootstrapConfig, BootstrapSettings};

const MIN_DRAIN_TIMEOUT_SECS: u64 = 5;
const MAX_DRAIN_TIMEOUT_SECS: u64 = 600;

/// Static descriptor capturing a gateway's shared config metadata, env keys, and error strings.
#[derive(Clone, Copy, Debug)]
pub struct BaseSpec {
    pub service_name: &'static str,
    pub bind_env_key: &'static str,
    pub invalid_bind_err: &'static str,
    pub config_too_large_err: &'static str,
    pub config_utf8_err: &'static str,
    pub invalid_toml_err: &'static str,
    pub invalid_limits_err: &'static str,
    pub port_collision_err: &'static str,
}

macro_rules! base_specs {
    ($($id:ident: ($name:literal, $env:expr, $limits:literal, $prefix:literal)),* $(,)?) => {
        $(pub const $id: Self = Self {
            service_name: $name,
            bind_env_key: $env,
            invalid_bind_err: concat!("invalid GAMJA_", stringify!($id), "_BIND"),
            config_too_large_err: concat!($name, " config exceeds 128 KiB"),
            config_utf8_err: concat!($name, " config must be UTF-8"),
            invalid_toml_err: concat!("invalid ", $name, " TOML config"),
            invalid_limits_err: concat!("invalid ", $name, " ", $limits),
            port_collision_err: concat!($prefix, " bind and metrics_bind cannot share a port"),
        };)*
    };
}

impl BaseSpec {
    base_specs! {
        CONSOLE: ("gamja-console", env::CONSOLE_BIND, "resource or sampling bounds", "console"),
        S3: ("gamja-gw-s3", env::S3_BIND, "resource limits", "S3"),
        TABLE: ("gamja-gw-table", env::TABLE_BIND, "resource limits", "table gateway"),
        WEBDAV: ("gamja-gw-webdav", env::WEBDAV_BIND, "resource limits", "WebDAV"),
        REGISTRY: ("gamja-gw-registry", env::REGISTRY_BIND, "worker or drain limits", "registry"),
        NFS: ("gamja-gw-nfs", env::NFS_BIND, "limits", "NFS"),
        SQS: ("gamja-gw-sqs", env::SQS_BIND, "resource limits", "SQS"),
        FUNCTION: ("gamja-gw-function", env::FUNCTION_BIND, "resource limits", "Function"),
        RDB: ("gamja-gw-rdb", env::RDB_BIND, "resource limits", "RDB"),
        KVSTORE: ("gamja-gw-kvstore", env::KVSTORE_BIND, "resource limits", "KVStore"),
        ID_VAULT: ("gamja-id", env::ID_VAULT_BIND, "resource limits", "id-vault"),
        AUTOPILOT: ("gamja-autopilot", env::AUTOPILOT_BIND, "resource limits", "autopilot"),
    }
}

// Distinguish a missing key from an explicit value, including JSON null.
fn present<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

/// Deserialization helper for gateways composing [`BaseConfig`] with a service-specific
/// default listener `bind` port.
#[derive(Deserialize)]
pub struct BaseConfigWire {
    #[serde(default, deserialize_with = "present")]
    pub bind: Option<SocketAddr>,
    #[serde(default = "default_metrics_bind")]
    pub metrics_bind: Option<SocketAddr>,
    #[serde(default, deserialize_with = "present")]
    pub drain_timeout_seconds: Option<u64>,
    #[serde(default = "default_agent_wait_secs")]
    pub agent_wait_seconds: u64,
    #[serde(default)]
    pub bootstrap: Option<BootstrapSettings>,
    // Even a null value is an unknown key on services without plane admission.
    #[serde(default, deserialize_with = "present")]
    pub plane_isolation: Option<Option<PlaneIsolationLimitsWire>>,
}

impl BaseConfigWire {
    /// Decode the final flattened field after the gateway has consumed its own keys.
    /// Gateways with other flattened settings must collect those before rejecting leftovers.
    pub fn deserialize_strict<'de, const PORT: u16, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<BaseConfig, D::Error> {
        Ok(Self::decode(deserializer)?.into_base(crate::loopback_addr(PORT)))
    }

    /// Services without plane admission must reject even an empty plane table.
    pub fn deserialize_without_planes<'de, const PORT: u16, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<BaseConfig, D::Error> {
        let wire = Self::decode(deserializer)?;
        if wire.plane_isolation.is_some() {
            return Err(serde::de::Error::custom("unknown field `plane_isolation`"));
        }
        Ok(wire.into_base(crate::loopback_addr(PORT)))
    }

    /// Decode shared fields strictly before applying service-specific bind and drain defaults.
    pub fn decode<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct StrictBase {
            #[serde(flatten)]
            base: BaseConfigWire,
            #[serde(flatten)]
            _unknown: contracts::validation::RejectUnknownFields,
        }
        Ok(StrictBase::deserialize(deserializer)?.base)
    }

    /// Materialize [`BaseConfig`], falling back to `default_bind` when `bind` was omitted.
    pub(crate) fn into_base(self, default_bind: SocketAddr) -> BaseConfig {
        self.into_base_with_drain(default_bind, default_drain_secs())
    }

    /// Materialize [`BaseConfig`], falling back to `default_bind` and `default_drain_seconds`
    /// when omitted in the wire config.
    pub fn into_base_with_drain(
        self,
        default_bind: SocketAddr,
        default_drain_seconds: u64,
    ) -> BaseConfig {
        BaseConfig {
            bind: self.bind.unwrap_or(default_bind),
            metrics_bind: self.metrics_bind,
            drain_timeout_seconds: self.drain_timeout_seconds.unwrap_or(default_drain_seconds),
            agent_wait_seconds: self.agent_wait_seconds,
            bootstrap: self.bootstrap,
            plane_isolation: self.plane_isolation.flatten(),
        }
    }
}

/// Shared base configuration fields common to all stateless Gamja gateways:
/// listener bind, optional Prometheus metrics bind, graceful drain timeout,
/// initial agent readiness wait, and optional cluster/direct bootstrap settings.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BaseConfig {
    pub bind: SocketAddr,
    #[serde(default = "default_metrics_bind")]
    pub metrics_bind: Option<SocketAddr>,
    #[serde(default = "default_drain_secs")]
    pub drain_timeout_seconds: u64,
    #[serde(default = "default_agent_wait_secs")]
    pub agent_wait_seconds: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bootstrap: Option<BootstrapSettings>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plane_isolation: Option<PlaneIsolationLimitsWire>,
}

impl BaseConfig {
    /// Construct default gateway base settings bound to `bind`.
    pub const fn with_bind(bind: SocketAddr) -> Self {
        Self {
            bind,
            metrics_bind: default_metrics_bind(),
            drain_timeout_seconds: default_drain_secs(),
            agent_wait_seconds: default_agent_wait_secs(),
            bootstrap: None,
            plane_isolation: None,
        }
    }

    /// Resolve effective two-phase CP/DP [`PlaneIsolationLimits`] for `max_active_requests`.
    #[must_use]
    pub fn effective_plane_isolation(&self, max_active_requests: usize) -> PlaneIsolationLimits {
        self.plane_isolation
            .unwrap_or_default()
            .into_limits(max_active_requests)
    }

    /// Validate shared drain timeout, distinct metrics port, optional bootstrap config, and
    /// plane isolation limits (when explicitly configured).
    pub fn validate(&self, spec: &BaseSpec) -> Result<()> {
        self.validate_common(spec)?;
        if let Some(wire) = self.plane_isolation {
            wire.into_limits(8).validate(spec.invalid_limits_err)?;
        }
        Ok(())
    }

    /// Resolve cluster or direct bootstrap settings for `service_name`.
    pub fn build_bootstrap_config(&self, service_name: &str) -> Result<BootstrapConfig> {
        BootstrapSettings::resolve(self.bootstrap.as_ref(), service_name)
    }

    /// Validate shared drain timeout, distinct listener/metrics ports, and optional bootstrap config.
    fn validate_common(&self, spec: &BaseSpec) -> Result<()> {
        if !(MIN_DRAIN_TIMEOUT_SECS..=MAX_DRAIN_TIMEOUT_SECS).contains(&self.drain_timeout_seconds)
        {
            return Err(Error::InvalidArgument(spec.invalid_limits_err.into()));
        }
        check_distinct_port(self.bind, self.metrics_bind, spec.port_collision_err)?;
        if self.bootstrap.is_some() {
            let _ = self.build_bootstrap_config(spec.service_name)?;
        }
        Ok(())
    }

    /// Validate shared base fields and resolve + validate effective plane isolation limits
    /// against `max_active_requests`.
    pub fn validate_with_max_active(
        &self,
        spec: &BaseSpec,
        max_active_requests: usize,
    ) -> Result<()> {
        self.validate_common(spec)?;
        self.effective_plane_isolation(max_active_requests)
            .validate(spec.invalid_limits_err)
    }

    /// Apply shared gateway environment overrides (`bind`, metrics, drain/agent wait, bootstrap,
    /// and optional `GAMJA_{PREAUTH,CP,DP}_*` plane isolation limits).
    pub fn apply_env<F>(&mut self, env: &EnvReader<F>, spec: &BaseSpec) -> Result<()>
    where
        F: Fn(&str) -> Option<String>,
    {
        self.apply_env_without_planes(env, spec)?;
        let mut wire = self.plane_isolation.unwrap_or_default();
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
            let prev = b;
            if let Some(v) = crate::config::parse_env(env, max_conc, None)? {
                b.max_concurrent = Some(v);
            }
            if let Some(v) = crate::config::parse_env(env, rps, None)? {
                b.rate_limit_rps = Some(v);
            }
            if let Some(v) = crate::config::parse_env(env, burst, None)? {
                b.burst = Some(v);
            }
            if b != prev {
                *slot = Some(b);
                changed = true;
            }
        }
        if changed {
            self.plane_isolation = Some(wire);
        }
        Ok(())
    }

    /// Apply listener, timeout and bootstrap settings for services without plane admission.
    pub fn apply_env_without_planes<F>(&mut self, env: &EnvReader<F>, spec: &BaseSpec) -> Result<()>
    where
        F: Fn(&str) -> Option<String>,
    {
        env.set_parsed(spec.bind_env_key, &mut self.bind, spec.invalid_bind_err)?;
        env.set_metrics_bind(&mut self.metrics_bind)?;
        env.set_parsed(
            env::DRAIN_TIMEOUT_SECS,
            &mut self.drain_timeout_seconds,
            "invalid GAMJA_DRAIN_TIMEOUT_SECS",
        )?;
        env.set_parsed(
            env::AGENT_WAIT_SECS,
            &mut self.agent_wait_seconds,
            "invalid GAMJA_AGENT_WAIT_SECS",
        )?;
        if env.has(env::CONTROLLER) || env.has(env::AGENT) {
            let boot = BootstrapConfig::from_env_with(env.getter())?;
            self.bootstrap = Some(BootstrapSettings::from(boot));
        }
        if let Some(boot) = self.bootstrap.as_mut() {
            if let Some(raw) = (env.getter())(env::CERT_DNS) {
                boot.cert_dns = model::text::split_csv(&raw);
            }
            if let Some(raw) = (env.getter())(env::CERT_IPS) {
                boot.cert_ips = model::text::split_csv(&raw);
            }
        }
        Ok(())
    }
}
