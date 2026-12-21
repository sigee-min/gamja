//! Shared gateway configuration contracts, base settings, views, runtime limits, and loaders.

mod base;
mod limits;
mod security;

pub use base::{
    BaseConfig, BaseConfigWire, BaseSpec, MAX_DRAIN_TIMEOUT_SECS, MIN_DRAIN_TIMEOUT_SECS,
};
pub use limits::{
    DEFAULT_BODY_READ_TIMEOUT_SECS, DEFAULT_CLOCK_SKEW_SECS, DEFAULT_CLUSTER,
    DEFAULT_MAX_BLOCKING_WORKERS_CAP, DEFAULT_MAX_CONNECTIONS_CAP, DEFAULT_MAX_INFLIGHT_BODY_BYTES,
    DEFAULT_PLANE_CONCURRENCY_RETRY_AFTER_SECS, DEFAULT_REGION, MAX_BODY_BYTES_CEILING,
    MAX_CONTROL_PLANE_CONCURRENT, MAX_DATA_PLANE_CONCURRENT, MAX_INFLIGHT_BODY_BYTES_CEILING,
    MAX_IO_WORKER_THREADS, MAX_PLANE_BURST, MAX_PLANE_CONCURRENCY_RETRY_AFTER_SECS,
    MAX_PLANE_RATE_LIMIT_RPS, MAX_PREAUTH_CONCURRENT, MAX_STREAM_BUFFER_BYTES,
    MAX_STREAM_BUFFER_COUNT, MIN_BODY_BYTES, MIN_PLANE_CONCURRENCY_RETRY_AFTER_SECS,
    MIN_STREAM_BUFFER_BYTES, MIN_STREAM_BUFFER_COUNT, PlaneBudgetLimits, PlaneBudgetLimitsWire,
    PlaneIsolationLimits, PlaneIsolationLimitsWire, RuntimeLimits, TransferBounds, TransferLimits,
    effective_body_read_timeout, effective_inflight_body_bytes, validate_body_limits,
    validate_cluster_name, validate_conn_active, validate_region,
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

/// Parse an env override via [`std::str::FromStr`], defaulting the label to `"invalid {key}"`.
pub fn parse_env<T: std::str::FromStr, F: Fn(&str) -> Option<String>>(
    env: &EnvReader<F>,
    key: &str,
    err_msg: Option<&'static str>,
) -> Result<Option<T>>
where
    T::Err: std::fmt::Display,
{
    env.get(key)
        .map(|raw| {
            raw.parse::<T>().map_err(|e| match err_msg {
                Some(msg) => Error::invalid_input(msg, e),
                None => {
                    let mut msg = String::with_capacity(key.len() + 64);
                    let _ =
                        std::fmt::Write::write_fmt(&mut msg, format_args!("invalid {key}: {e}"));
                    Error::InvalidArgument(msg.into())
                }
            })
        })
        .transpose()
}

/// Derive a [`GatewayConfigSpec`] adapter from one ordered role environment declaration.
#[macro_export]
macro_rules! impl_gateway_config_spec {
    (
        $cfg:ident,
        $spec:expr
        $(, has_planes: $has_planes:expr)?
        $(, resolve_paths: |$rp_self:ident, $rp_dir:ident| $rp_body:block)?
        $(, process_env: || $pe_body:block)?
        , env: [ $($items:tt)* ] $(,)?
    ) => {
        impl $crate::GatewayConfigSpec for $cfg {
            const SPEC: $crate::BaseSpec = $spec;
            $(const HAS_PLANES: bool = $has_planes;)?

            fn base(&self) -> &$crate::BaseConfig { &self.base }
            fn base_mut(&mut self) -> &mut $crate::BaseConfig { &mut self.base }
            fn resolve_paths(&mut self, base_dir: &std::path::Path) {
                self.authz.resolve_paths(base_dir);
                $(let ($rp_self, $rp_dir) = (&mut *self, base_dir); $rp_body)?
            }
            $(fn process_env_get() -> model::Result<$crate::EnvLookup> { $pe_body })?
            fn apply_service_env<F: Fn(&str) -> Option<String>>(
                &mut self,
                env: &$crate::EnvReader<F>,
            ) -> model::Result<()> {
                $crate::impl_gateway_config_spec!(@env self, env; $($items)*);
                Ok(())
            }
            fn validate_config(&self) -> model::Result<()> { self.validate() }
        }
    };
    (@env $self:ident, $env:ident;) => {};
    (@env $self:ident, $env:ident; str $key:expr => $($field:ident).+ , $($rest:tt)*) => {
        $env.set_str($key, &mut $self.$($field).+);
        $crate::impl_gateway_config_spec!(@env $self, $env; $($rest)*);
    };
    (@env $self:ident, $env:ident; opt_str $key:expr => $($field:ident).+ , $($rest:tt)*) => {
        $env.set_opt_str($key, &mut $self.$($field).+);
        $crate::impl_gateway_config_spec!(@env $self, $env; $($rest)*);
    };
    (@env $self:ident, $env:ident; parse $key:expr => $($field:ident).+ $(: $err:literal)? , $($rest:tt)*) => {
        let err = $crate::impl_gateway_config_spec!(@err $($err)?);
        if let Some(v) = $crate::config::parse_env($env, $key, err)? { $self.$($field).+ = v; }
        $crate::impl_gateway_config_spec!(@env $self, $env; $($rest)*);
    };
    (@env $self:ident, $env:ident; opt_parse $key:expr => $($field:ident).+ $(: $err:literal)? , $($rest:tt)*) => {
        let err = $crate::impl_gateway_config_spec!(@err $($err)?);
        if let Some(v) = $crate::config::parse_env($env, $key, err)? { $self.$($field).+ = Some(v); }
        $crate::impl_gateway_config_spec!(@env $self, $env; $($rest)*);
    };
    (@env $self:ident, $env:ident; pool $prefix:literal , $($rest:tt)*) => {
        $crate::impl_gateway_config_spec!(@env $self, $env;
            parse concat!($prefix, "_MAX_CONNECTIONS") => max_connections,
            parse concat!($prefix, "_MAX_BLOCKING_WORKERS") => max_blocking_workers,
            $($rest)*);
    };
    (@env $self:ident, $env:ident; body_limits $prefix:literal , $($rest:tt)*) => {
        $crate::impl_gateway_config_spec!(@env $self, $env;
            parse concat!($prefix, "_MAX_BODY_BYTES") => max_body_bytes,
            parse concat!($prefix, "_MAX_INFLIGHT_BODY_BYTES") => max_inflight_body_bytes,
            $($rest)*);
    };
    (@env $self:ident, $env:ident; bool $key:expr => $($field:ident).+ , $($rest:tt)*) => {
        $env.set_bool($key, &mut $self.$($field).+)?;
        $crate::impl_gateway_config_spec!(@env $self, $env; $($rest)*);
    };
    (@env $self:ident, $env:ident; authz $($claim:expr)? , $($rest:tt)*) => {
        $self.authz.apply_env($env $(, $claim)?)?;
        $crate::impl_gateway_config_spec!(@env $self, $env; $($rest)*);
    };
    (@env $self:ident, $env:ident; origin_auth , $($rest:tt)*) => {
        $crate::apply_origin_auth_env($env, &mut $self.auth)?;
        $crate::impl_gateway_config_spec!(@env $self, $env; $($rest)*);
    };
    (@env $self:ident, $env:ident; custom |$c:ident, $e:ident| $body:block , $($rest:tt)*) => {
        { let ($c, $e) = (&mut *$self, $env); $body }
        $crate::impl_gateway_config_spec!(@env $self, $env; $($rest)*);
    };
    (@err) => { None };
    (@err $msg:literal) => { Some($msg) };
}
