//! Shared gateway configuration contracts, base settings, views, runtime limits, and loaders.

mod base;
mod limits;
mod security;

#[cfg(feature = "config-test-support")]
pub mod test_support;

pub use base::{
    BaseConfig, BaseConfigWire, BaseSpec, MAX_DRAIN_TIMEOUT_SECS, MIN_DRAIN_TIMEOUT_SECS,
};
pub use limits::{
    DEFAULT_PLANE_CONCURRENCY_RETRY_AFTER_SECS, MAX_CONTROL_PLANE_CONCURRENT,
    MAX_DATA_PLANE_CONCURRENT, MAX_IO_WORKER_THREADS, MAX_PLANE_BURST,
    MAX_PLANE_CONCURRENCY_RETRY_AFTER_SECS, MAX_PLANE_RATE_LIMIT_RPS, MAX_PREAUTH_CONCURRENT,
    MAX_STREAM_BUFFER_BYTES, MAX_STREAM_BUFFER_COUNT, MIN_PLANE_CONCURRENCY_RETRY_AFTER_SECS,
    MIN_STREAM_BUFFER_BYTES, MIN_STREAM_BUFFER_COUNT, PlaneBudgetLimits, PlaneBudgetLimitsWire,
    PlaneIsolationLimits, PlaneIsolationLimitsWire, RuntimeLimits, TransferBounds, TransferLimits,
};
#[cfg(feature = "authority")]
pub use security::apply_origin_auth_env;
pub use security::{
    AuthzSettings, OriginSecurity, OriginSecurityView, OriginSecurityViewMut,
    RoleClaimAuthzSettings,
};

use crate::EnvReader;
use contracts::validation::MAX_CONFIG_BYTES;
use model::{Error, Result};
use serde::de::DeserializeOwned;
use std::path::Path;

/// Parse a gateway TOML document, preserving unknown-field diagnostics without leaking values.
pub fn parse_toml_config<C: DeserializeOwned>(text: &str, spec: &BaseSpec) -> Result<C> {
    toml::from_str(text).map_err(|err| {
        if err.message().starts_with("unknown field ") {
            Error::invalid_input(spec.invalid_toml_err, err.message())
        } else {
            Error::InvalidArgument(spec.invalid_toml_err.into())
        }
    })
}

/// Read a bounded UTF-8 gateway config file, parse it, run post-parse path normalization,
/// apply environment overrides, and validate the resulting config.
pub fn read_config<C>(
    path: &Path,
    spec: &BaseSpec,
    parse: impl FnOnce(&str) -> Result<C>,
    after_parse: impl FnOnce(&Path, &mut C),
    apply_env: impl FnOnce(&mut C) -> Result<()>,
    validate: impl FnOnce(&C) -> Result<()>,
) -> Result<C> {
    let text = model::fs::read_text(path, MAX_CONFIG_BYTES).map_err(|err| match err {
        Error::ResourceExhausted(_) => Error::InvalidArgument(spec.config_too_large_err.into()),
        Error::InvalidArgument(_) => Error::InvalidArgument(spec.config_utf8_err.into()),
        other => other,
    })?;
    let mut cfg = parse(&text)?;
    let base = path.parent().unwrap_or_else(|| Path::new("."));
    after_parse(base, &mut cfg);
    apply_env(&mut cfg)?;
    validate(&cfg)?;
    Ok(cfg)
}

/// Build a gateway config from `Default`, apply environment overrides via `get`, and validate it.
pub fn load_env<C, F>(
    get: F,
    apply_env: impl FnOnce(&mut C, F) -> Result<()>,
    validate: impl FnOnce(&C) -> Result<()>,
) -> Result<C>
where
    C: Default,
    F: Fn(&str) -> Option<String>,
{
    let mut cfg = C::default();
    apply_env(&mut cfg, get)?;
    validate(&cfg)?;
    Ok(cfg)
}

/// Configuration contract implemented by stateless gateway and console configs.
pub trait GatewayConfig: Sized {
    /// Load configuration from a TOML file path.
    fn read(path: &Path) -> Result<Self>;

    /// Load configuration from process environment variables.
    fn from_env() -> Result<Self>;

    /// Validate configuration invariants before starting listeners or pools.
    fn validate(&self) -> Result<()>;
}

/// Boxed process environment lookup closure for [`GatewayConfigSpec::process_env_get`].
pub type EnvLookup = Box<dyn Fn(&str) -> Option<String>>;

/// Single-authority declarative configuration pipeline for stateless protocol gateways.
///
/// Implementors provide only their [`BaseSpec`], base accessor, service-specific relative path
/// resolution, service-specific environment bindings, and domain validations.
pub trait GatewayConfigSpec: Default + DeserializeOwned {
    const SPEC: BaseSpec;
    const HAS_PLANES: bool = true;

    fn base(&self) -> &BaseConfig;
    fn base_mut(&mut self) -> &mut BaseConfig;

    fn resolve_paths(&mut self, _base_dir: &Path) {}

    fn apply_service_env<F>(&mut self, _env: &EnvReader<F>) -> Result<()>
    where
        F: Fn(&str) -> Option<String>,
    {
        Ok(())
    }

    fn validate_config(&self) -> Result<()>;

    /// Process environment lookup hook; override only when raw OS-string inspection is required.
    fn process_env_get() -> Result<EnvLookup> {
        Ok(Box::new(|key| std::env::var(key).ok()))
    }

    /// Apply base + service-specific environment overrides via `get`.
    fn apply_env_with(&mut self, get: impl Fn(&str) -> Option<String>) -> Result<()> {
        let env = EnvReader::new(get);
        if Self::HAS_PLANES {
            self.base_mut().apply_env(&env, &Self::SPEC)?;
        } else {
            self.base_mut()
                .apply_env_without_planes(&env, &Self::SPEC)?;
        }
        self.apply_service_env(&env)
    }

    /// Load from defaults, apply overrides via `get`, and validate.
    fn from_env_with(get: impl Fn(&str) -> Option<String>) -> Result<Self> {
        load_env(get, Self::apply_env_with, Self::validate_config)
    }

    /// Resolve cluster or direct transport bootstrap settings for this gateway.
    fn build_bootstrap_config(&self) -> Result<transport::BootstrapConfig> {
        self.base().build_bootstrap_config(Self::SPEC.service_name)
    }
}

impl<C: GatewayConfigSpec> GatewayConfig for C {
    fn read(path: &Path) -> Result<Self> {
        read_config(
            path,
            &Self::SPEC,
            |text| parse_toml_config(text, &Self::SPEC),
            |base, cfg| cfg.resolve_paths(base),
            |cfg| {
                let get = Self::process_env_get()?;
                cfg.apply_env_with(&*get)
            },
            Self::validate_config,
        )
    }

    fn from_env() -> Result<Self> {
        let get = Self::process_env_get()?;
        Self::from_env_with(&*get)
    }

    fn validate(&self) -> Result<()> {
        self.validate_config()
    }
}
