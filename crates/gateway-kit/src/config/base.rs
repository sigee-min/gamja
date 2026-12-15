use crate::{
    EnvReader, PlaneIsolationLimits, PlaneIsolationLimitsWire, check_distinct_port,
    default_agent_wait_secs, default_drain_secs, default_metrics_bind,
};
use model::{Error, Result, env};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use transport::{BootstrapConfig, BootstrapSettings};

/// Minimum graceful drain timeout (seconds) shared by stateless gateways.
pub const MIN_DRAIN_TIMEOUT_SECS: u64 = 5;
/// Maximum graceful drain timeout (seconds) shared by stateless gateways.
pub const MAX_DRAIN_TIMEOUT_SECS: u64 = 600;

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

impl BaseSpec {
    const fn standard(
        service_name: &'static str,
        bind_env_key: &'static str,
        errs: [&'static str; 6],
    ) -> Self {
        Self {
            service_name,
            bind_env_key,
            invalid_bind_err: errs[0],
            config_too_large_err: errs[1],
            config_utf8_err: errs[2],
            invalid_toml_err: errs[3],
            invalid_limits_err: errs[4],
            port_collision_err: errs[5],
        }
    }

    pub const CONSOLE: Self = Self::standard(
        "gamja-console",
        env::CONSOLE_BIND,
        [
            "invalid GAMJA_CONSOLE_BIND",
            "gamja-console config exceeds 128 KiB",
            "gamja-console config must be UTF-8",
            "invalid gamja-console TOML config",
            "invalid gamja-console resource or sampling bounds",
            "console bind and metrics_bind cannot share a port",
        ],
    );

    pub const S3: Self = Self::standard(
        "gamja-gw-s3",
        env::S3_BIND,
        [
            "invalid GAMJA_S3_BIND",
            "gamja-gw-s3 config exceeds 128 KiB",
            "gamja-gw-s3 config must be UTF-8",
            "invalid gamja-gw-s3 TOML config",
            "invalid gamja-gw-s3 resource limits",
            "S3 bind and metrics_bind cannot share a port",
        ],
    );

    pub const TABLE: Self = Self::standard(
        "gamja-gw-table",
        env::TABLE_BIND,
        [
            "invalid GAMJA_TABLE_BIND",
            "gamja-gw-table config exceeds 128 KiB",
            "gamja-gw-table config must be UTF-8",
            "invalid gamja-gw-table TOML config",
            "invalid gamja-gw-table resource limits",
            "table gateway bind and metrics_bind cannot share a port",
        ],
    );

    pub const WEBDAV: Self = Self::standard(
        "gamja-gw-webdav",
        env::WEBDAV_BIND,
        [
            "invalid GAMJA_WEBDAV_BIND",
            "gamja-gw-webdav config exceeds 128 KiB",
            "gamja-gw-webdav config must be UTF-8",
            "invalid gamja-gw-webdav TOML config",
            "invalid gamja-gw-webdav resource limits",
            "WebDAV bind and metrics_bind cannot share a port",
        ],
    );

    pub const REGISTRY: Self = Self::standard(
        "gamja-gw-registry",
        env::REGISTRY_BIND,
        [
            "invalid GAMJA_REGISTRY_BIND",
            "gamja-gw-registry config exceeds 128 KiB",
            "gamja-gw-registry config must be UTF-8",
            "invalid gamja-gw-registry TOML config",
            "invalid gamja-gw-registry worker or drain limits",
            "registry bind and metrics_bind cannot share a port",
        ],
    );

    pub const NFS: Self = Self::standard(
        "gamja-gw-nfs",
        env::NFS_BIND,
        [
            "invalid GAMJA_NFS_BIND",
            "gamja-gw-nfs config exceeds 128 KiB",
            "gamja-gw-nfs config must be UTF-8",
            "invalid gamja-gw-nfs TOML config",
            "invalid gamja-gw-nfs limits",
            "NFS bind and metrics_bind cannot share a port",
        ],
    );

    pub const SQS: Self = Self::standard(
        "gamja-gw-sqs",
        env::SQS_BIND,
        [
            "invalid GAMJA_SQS_BIND",
            "gamja-gw-sqs config exceeds 128 KiB",
            "gamja-gw-sqs config must be UTF-8",
            "invalid gamja-gw-sqs TOML config",
            "invalid gamja-gw-sqs resource limits",
            "SQS bind and metrics_bind cannot share a port",
        ],
    );

    pub const FUNCTION: Self = Self::standard(
        "gamja-gw-function",
        env::FUNCTION_BIND,
        [
            "invalid GAMJA_FUNCTION_BIND",
            "gamja-gw-function config exceeds 128 KiB",
            "gamja-gw-function config must be UTF-8",
            "invalid gamja-gw-function TOML config",
            "invalid gamja-gw-function resource limits",
            "Function bind and metrics_bind cannot share a port",
        ],
    );

    pub const RDB: Self = Self::standard(
        "gamja-gw-rdb",
        env::RDB_BIND,
        [
            "invalid GAMJA_RDB_BIND",
            "gamja-gw-rdb config exceeds 128 KiB",
            "gamja-gw-rdb config must be UTF-8",
            "invalid gamja-gw-rdb TOML config",
            "invalid gamja-gw-rdb resource limits",
            "RDB bind and metrics_bind cannot share a port",
        ],
    );

    pub const KVSTORE: Self = Self::standard(
        "gamja-gw-kvstore",
        env::KVSTORE_BIND,
        [
            "invalid GAMJA_KVSTORE_BIND",
            "gamja-gw-kvstore config exceeds 128 KiB",
            "gamja-gw-kvstore config must be UTF-8",
            "invalid gamja-gw-kvstore TOML config",
            "invalid gamja-gw-kvstore resource limits",
            "KVStore bind and metrics_bind cannot share a port",
        ],
    );

    pub const ID_VAULT: Self = Self::standard(
        "gamja-id",
        env::ID_VAULT_BIND,
        [
            "invalid GAMJA_ID_VAULT_BIND",
            "gamja-id config exceeds 128 KiB",
            "gamja-id config must be UTF-8",
            "invalid gamja-id TOML config",
            "invalid gamja-id resource limits",
            "id-vault bind and metrics_bind cannot share a port",
        ],
    );

    pub const AUTOPILOT: Self = Self::standard(
        "gamja-autopilot",
        env::AUTOPILOT_BIND,
        [
            "invalid GAMJA_AUTOPILOT_BIND",
            "gamja-autopilot config exceeds 128 KiB",
            "gamja-autopilot config must be UTF-8",
            "invalid gamja-autopilot TOML config",
            "invalid gamja-autopilot resource limits",
            "autopilot bind and metrics_bind cannot share a port",
        ],
    );
}

/// Deserialization helper for gateways composing [`BaseConfig`] with a service-specific
/// default listener `bind` port.
#[derive(Deserialize)]
pub struct BaseConfigWire {
    #[serde(default)]
    pub bind: Option<SocketAddr>,
    #[serde(default = "default_metrics_bind")]
    pub metrics_bind: Option<SocketAddr>,
    #[serde(default)]
    pub drain_timeout_seconds: Option<u64>,
    #[serde(default = "default_agent_wait_secs")]
    pub agent_wait_seconds: u64,
    #[serde(default)]
    pub bootstrap: Option<BootstrapSettings>,
    #[serde(default)]
    pub plane_isolation: Option<PlaneIsolationLimitsWire>,
}

impl BaseConfigWire {
    /// Decode the final flattened field after the gateway has consumed its own keys.
    /// Gateways with other flattened settings must collect those before rejecting leftovers.
    pub fn deserialize_strict<'de, const PORT: u16, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<BaseConfig, D::Error> {
        #[derive(Deserialize)]
        struct StrictBase {
            #[serde(flatten)]
            base: BaseConfigWire,
            #[serde(flatten)]
            _unknown: contracts::validation::RejectUnknownFields,
        }
        Ok(StrictBase::deserialize(deserializer)?
            .base
            .into_base(crate::loopback_addr(PORT)))
    }

    /// Materialize [`BaseConfig`], falling back to `default_bind` when `bind` was omitted.
    pub fn into_base(self, default_bind: SocketAddr) -> BaseConfig {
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
            plane_isolation: self.plane_isolation,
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

    /// Borrow these base fields as a read-only [`BaseView`].
    pub fn as_view(&self) -> BaseView<'_> {
        BaseView {
            bind: self.bind,
            metrics_bind: self.metrics_bind,
            drain_timeout_seconds: self.drain_timeout_seconds,
            agent_wait_seconds: self.agent_wait_seconds,
            bootstrap: self.bootstrap.as_ref(),
            plane_isolation: self.plane_isolation,
        }
    }

    /// Borrow these base fields mutably as a [`BaseViewMut`].
    pub fn as_view_mut(&mut self) -> BaseViewMut<'_> {
        BaseViewMut {
            bind: &mut self.bind,
            metrics_bind: &mut self.metrics_bind,
            drain_timeout_seconds: &mut self.drain_timeout_seconds,
            agent_wait_seconds: &mut self.agent_wait_seconds,
            bootstrap: &mut self.bootstrap,
            plane_isolation: Some(&mut self.plane_isolation),
        }
    }

    /// Resolve cluster or direct bootstrap settings for `service_name`.
    pub fn build_bootstrap_config(&self, service_name: &str) -> Result<BootstrapConfig> {
        self.as_view().build_bootstrap_config(service_name)
    }

    /// Apply shared gateway environment overrides (`bind`, metrics, drain/agent wait, bootstrap,
    /// and `GAMJA_{PREAUTH,CP,DP}_*` plane isolation limits).
    pub fn apply_env<F>(&mut self, env: &EnvReader<F>, spec: &BaseSpec) -> Result<()>
    where
        F: Fn(&str) -> Option<String>,
    {
        self.as_view_mut().apply_env(env, spec)
    }

    /// Validate shared drain timeout, distinct metrics port, optional bootstrap config, and
    /// plane isolation limits (when explicitly configured).
    pub fn validate(&self, spec: &BaseSpec) -> Result<()> {
        self.as_view().validate(spec)?;
        if let Some(wire) = self.plane_isolation {
            wire.into_limits(8).validate(spec.invalid_limits_err)?;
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
        self.as_view()
            .validate_with_max_active(spec, max_active_requests)
    }
}

/// Zero-copy borrowed view of a gateway's shared [`BaseConfig`] fields.
#[derive(Clone, Copy, Debug)]
pub struct BaseView<'a> {
    pub bind: SocketAddr,
    pub metrics_bind: Option<SocketAddr>,
    pub drain_timeout_seconds: u64,
    pub agent_wait_seconds: u64,
    pub bootstrap: Option<&'a BootstrapSettings>,
    pub plane_isolation: Option<PlaneIsolationLimitsWire>,
}

impl BaseView<'_> {
    /// Materialize an owned [`BaseConfig`] snapshot.
    pub fn to_owned_config(&self) -> BaseConfig {
        BaseConfig {
            bind: self.bind,
            metrics_bind: self.metrics_bind,
            drain_timeout_seconds: self.drain_timeout_seconds,
            agent_wait_seconds: self.agent_wait_seconds,
            bootstrap: self.bootstrap.cloned(),
            plane_isolation: self.plane_isolation,
        }
    }

    /// Resolve effective two-phase CP/DP [`PlaneIsolationLimits`] for `max_active_requests`.
    #[must_use]
    pub fn effective_plane_isolation(&self, max_active_requests: usize) -> PlaneIsolationLimits {
        self.plane_isolation
            .unwrap_or_default()
            .into_limits(max_active_requests)
    }

    /// Resolve cluster or direct bootstrap settings for `service_name`.
    pub fn build_bootstrap_config(&self, service_name: &str) -> Result<BootstrapConfig> {
        BootstrapSettings::resolve(self.bootstrap, service_name)
    }

    /// Validate shared drain timeout bounds (`5..=600` seconds).
    pub fn validate_drain_timeout(&self, err_msg: &'static str) -> Result<()> {
        if !(MIN_DRAIN_TIMEOUT_SECS..=MAX_DRAIN_TIMEOUT_SECS).contains(&self.drain_timeout_seconds)
        {
            return Err(Error::InvalidArgument(err_msg.into()));
        }
        Ok(())
    }

    /// Validate shared drain timeout, distinct listener/metrics ports, and optional bootstrap config.
    pub fn validate(&self, spec: &BaseSpec) -> Result<()> {
        self.validate_drain_timeout(spec.invalid_limits_err)?;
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
        self.validate(spec)?;
        self.effective_plane_isolation(max_active_requests)
            .validate(spec.invalid_limits_err)
    }
}

/// Mutable borrowed view of a gateway's shared [`BaseConfig`] fields for env overrides.
pub struct BaseViewMut<'a> {
    pub bind: &'a mut SocketAddr,
    pub metrics_bind: &'a mut Option<SocketAddr>,
    pub drain_timeout_seconds: &'a mut u64,
    pub agent_wait_seconds: &'a mut u64,
    pub bootstrap: &'a mut Option<BootstrapSettings>,
    pub plane_isolation: Option<&'a mut Option<PlaneIsolationLimitsWire>>,
}

impl BaseViewMut<'_> {
    /// Apply shared gateway environment overrides (`bind`, metrics, drain/agent wait, bootstrap,
    /// and optional `GAMJA_{PREAUTH,CP,DP}_*` plane isolation limits).
    pub fn apply_env<F>(&mut self, env: &EnvReader<F>, spec: &BaseSpec) -> Result<()>
    where
        F: Fn(&str) -> Option<String>,
    {
        env.set_parsed(spec.bind_env_key, self.bind, spec.invalid_bind_err)?;
        env.set_metrics_bind(self.metrics_bind)?;
        env.apply_drain_and_agent_wait(self.drain_timeout_seconds, self.agent_wait_seconds)?;
        env.apply_bootstrap_settings(self.bootstrap)?;
        if let Some(plane) = self.plane_isolation.as_deref_mut() {
            env.apply_plane_isolation(plane)?;
        }
        Ok(())
    }
}
