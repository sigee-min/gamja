//! Function daemon configuration shared by serve and check-config.

use contracts::validation::RejectUnknownFields;
use function::{
    aws::validation::MAX_ZIP_BYTES,
    ports::RuntimePolicyConfig,
    runtime::{SANDBOX_RSS_OVERHEAD_MIB, parse_internal_endpoint},
};
use gateway_kit::{
    BaseConfig, BaseConfigWire, BaseSpec, EnvReader, default_connections, load_env, read_config,
};
use model::{Error, Result, env};
use serde::Deserialize;
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};
use transport::{BootstrapConfig, http_client::EgressPolicy};

const DEFAULT_FUNCTION_DRAIN_SECS: u64 = 70;

const fn default_function_bind() -> SocketAddr {
    SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 8087)
}
fn default_region() -> String {
    "us-east-1".into()
}
const fn default_active_requests() -> usize {
    32
}
const fn default_blocking_workers() -> usize {
    16
}
fn default_max_body_bytes() -> usize {
    RuntimePolicyConfig::default().max_body_bytes
}
fn default_max_payload_bytes() -> usize {
    RuntimePolicyConfig::default().max_payload_bytes
}
const fn default_request_timeout_secs() -> u64 {
    65
}

#[derive(Clone, Debug, Deserialize)]
#[serde(from = "FunctionGatewayConfigWire")]
pub struct FunctionGatewayConfig {
    pub base: BaseConfig,
    pub region: String,
    pub max_connections: usize,
    pub max_active_requests: usize,
    pub max_blocking_workers: usize,
    pub max_body_bytes: usize,
    pub max_payload_bytes: usize,
    pub request_timeout_seconds: u64,
    pub runtime: RuntimeSettings,
    pub egress: EgressSettings,
    pub internal_gateways: InternalGateways,
    /// id-vault (`gamja-id`) `https://host:port` origin that mints and revokes execution-role
    /// STS sessions over cluster mTLS. Unset leaves execution roles unavailable (retriable).
    pub id_vault_url: Option<String>,
    pub auth: auth::OriginAuthFileSettings,
    pub authz: gateway_kit::AuthzSettings,
    pub(crate) config_dir: Option<PathBuf>,
}

#[derive(Deserialize)]
struct FunctionGatewayConfigWire {
    #[serde(flatten)]
    base: BaseConfigWire,
    #[serde(default = "default_region")]
    region: String,
    #[serde(default = "default_connections")]
    max_connections: usize,
    #[serde(default = "default_active_requests")]
    max_active_requests: usize,
    #[serde(default = "default_blocking_workers")]
    max_blocking_workers: usize,
    #[serde(default = "default_max_body_bytes")]
    max_body_bytes: usize,
    #[serde(default = "default_max_payload_bytes")]
    max_payload_bytes: usize,
    #[serde(default = "default_request_timeout_secs")]
    request_timeout_seconds: u64,
    #[serde(default)]
    runtime: RuntimeSettings,
    #[serde(default)]
    egress: EgressSettings,
    #[serde(default)]
    internal_gateways: InternalGateways,
    #[serde(default)]
    id_vault_url: Option<String>,
    #[serde(default)]
    auth: auth::OriginAuthFileSettings,
    #[serde(default)]
    authz: gateway_kit::AuthzSettings,
    #[serde(flatten)]
    _deny_unknown: RejectUnknownFields,
}

impl From<FunctionGatewayConfigWire> for FunctionGatewayConfig {
    fn from(w: FunctionGatewayConfigWire) -> Self {
        Self {
            base: w
                .base
                .into_base_with_drain(default_function_bind(), DEFAULT_FUNCTION_DRAIN_SECS),
            region: w.region,
            max_connections: w.max_connections,
            max_active_requests: w.max_active_requests,
            max_blocking_workers: w.max_blocking_workers,
            max_body_bytes: w.max_body_bytes,
            max_payload_bytes: w.max_payload_bytes,
            request_timeout_seconds: w.request_timeout_seconds,
            runtime: w.runtime,
            egress: w.egress,
            internal_gateways: w.internal_gateways,
            id_vault_url: w.id_vault_url,
            auth: w.auth,
            authz: w.authz,
            config_dir: None,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RuntimeSettings {
    pub max_isolates: usize,
    pub max_async_workers: usize,
    pub max_memory_mb: u32,
    pub max_timeout_seconds: u64,
    pub code_cache_bytes: u64,
    pub invocation_record_ttl_secs: u64,
}

impl Default for RuntimeSettings {
    fn default() -> Self {
        let policy = RuntimePolicyConfig::default();
        Self {
            max_isolates: policy.max_isolates,
            max_async_workers: 2,
            max_memory_mb: policy.max_memory_mb,
            max_timeout_seconds: policy.max_timeout_seconds,
            code_cache_bytes: policy.code_cache_bytes,
            invocation_record_ttl_secs: function::invocations::DEFAULT_INVOCATION_RECORD_TTL_SECS,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EgressSettings {
    pub enabled: bool,
    pub connect_timeout_seconds: u64,
    pub request_timeout_seconds: u64,
    pub max_response_bytes: usize,
}

impl Default for EgressSettings {
    fn default() -> Self {
        let policy = EgressPolicy::default();
        Self {
            enabled: true,
            connect_timeout_seconds: policy.connect_timeout.as_secs(),
            request_timeout_seconds: policy.request_timeout.as_secs(),
            max_response_bytes: policy.max_response_bytes,
        }
    }
}

impl EgressSettings {
    pub fn policy(&self) -> EgressPolicy {
        EgressPolicy {
            connect_timeout: Duration::from_secs(self.connect_timeout_seconds),
            request_timeout: Duration::from_secs(self.request_timeout_seconds),
            max_response_bytes: self.max_response_bytes,
            ..EgressPolicy::default()
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct InternalGateways {
    pub s3_endpoint: Option<String>,
    pub sqs_endpoint: Option<String>,
    pub table_endpoint: Option<String>,
}

impl InternalGateways {
    /// Bootstrap determines the cluster TLS mode after static configuration checks.
    pub(crate) fn validate(&self, mtls: Option<bool>) -> Result<()> {
        let origin = |url: &str| {
            parse_internal_endpoint(url)
                .map_err(|e| Error::InvalidArgument(e.detail().to_owned().into()))
        };
        // S3 uses its own HTTP transport, independent of cluster TLS.
        if let Some(url) = &self.s3_endpoint {
            origin(url)?;
        }
        for url in [&self.sqs_endpoint, &self.table_endpoint]
            .into_iter()
            .flatten()
        {
            let uri = origin(url)?
                .origin
                .parse()
                .map_err(|_| Error::InvalidArgument("invalid internal gateway URL".into()))?;
            gateway_kit::http::validate_cluster_endpoint(&uri, mtls)?;
        }
        Ok(())
    }
}

impl Default for FunctionGatewayConfig {
    fn default() -> Self {
        let mut base = BaseConfig::with_bind(default_function_bind());
        base.drain_timeout_seconds = DEFAULT_FUNCTION_DRAIN_SECS;
        let policy = RuntimePolicyConfig::default();
        Self {
            base,
            region: default_region(),
            max_connections: default_connections(),
            max_active_requests: default_active_requests(),
            max_blocking_workers: default_blocking_workers(),
            max_body_bytes: policy.max_body_bytes,
            max_payload_bytes: policy.max_payload_bytes,
            request_timeout_seconds: default_request_timeout_secs(),
            runtime: RuntimeSettings::default(),
            egress: EgressSettings::default(),
            internal_gateways: InternalGateways::default(),
            id_vault_url: None,
            auth: Default::default(),
            authz: Default::default(),
            config_dir: None,
        }
    }
}

impl FunctionGatewayConfig {
    pub fn effective_async_workers(&self) -> usize {
        self.runtime
            .max_async_workers
            .min(self.runtime.max_isolates)
            .max(1)
    }

    pub fn runtime_policy(&self) -> RuntimePolicyConfig {
        RuntimePolicyConfig {
            max_isolates: self.runtime.max_isolates,
            max_memory_mb: self.runtime.max_memory_mb,
            max_timeout_seconds: self.runtime.max_timeout_seconds,
            code_cache_bytes: self.runtime.code_cache_bytes,
            egress_enabled: self.egress.enabled,
            max_payload_bytes: self.max_payload_bytes,
            max_body_bytes: self.max_body_bytes,
        }
    }

    pub fn build_bootstrap_config(&self) -> Result<BootstrapConfig> {
        self.base
            .build_bootstrap_config(BaseSpec::FUNCTION.service_name)
    }

    pub fn read(path: &Path) -> Result<Self> {
        read_config(
            path,
            &BaseSpec::FUNCTION,
            |text| {
                toml::from_str(text)
                    .map_err(|_| Error::InvalidArgument(BaseSpec::FUNCTION.invalid_toml_err.into()))
            },
            |base, cfg| {
                cfg.authz.resolve_paths(base);
                cfg.config_dir = Some(base.to_owned());
            },
            |cfg| cfg.apply_env_with(|key| std::env::var(key).ok()),
            Self::validate,
        )
    }

    pub fn from_env() -> Result<Self> {
        load_env(
            |key| std::env::var(key).ok(),
            Self::apply_env_with,
            Self::validate,
        )
    }

    fn apply_env_with(&mut self, get: impl Fn(&str) -> Option<String>) -> Result<()> {
        let env = EnvReader::new(get);
        self.base.apply_env(&env, &BaseSpec::FUNCTION)?;
        env.set_str(env::FUNCTION_REGION, &mut self.region);
        env.set_parsed(
            env::FUNCTION_MAX_CONNECTIONS,
            &mut self.max_connections,
            "invalid Function max_connections",
        )?;
        env.set_opt_str(
            env::FUNCTION_S3_ENDPOINT,
            &mut self.internal_gateways.s3_endpoint,
        );
        env.set_opt_str(
            env::FUNCTION_SQS_ENDPOINT,
            &mut self.internal_gateways.sqs_endpoint,
        );
        env.set_opt_str(
            env::FUNCTION_TABLE_ENDPOINT,
            &mut self.internal_gateways.table_endpoint,
        );
        env.set_opt_str(env::ID_VAULT_URL, &mut self.id_vault_url);
        self.authz.apply_env(&env)?;
        env.apply_edge_origin_env(
            &[env::PUBLIC_ORIGIN],
            &mut self.auth.public_origin,
            &mut self.auth.allow_insecure_loopback,
            &self.auth.trusted_proxy_ips,
            &self.auth.trusted_proxy_cidrs,
        )
    }

    pub(crate) fn validate_container_memory(&self, limit_bytes: Option<u64>) -> Result<()> {
        const MIB: u64 = 1 << 20;
        // Covers the gateway, the default code cache and the shared request body budget.
        const GATEWAY_RESERVE_MIB: u64 = 512;

        let Some(limit_bytes) = limit_bytes else {
            return Ok(());
        };
        let cache_excess_mib = self
            .runtime
            .code_cache_bytes
            .saturating_sub(RuntimePolicyConfig::default().code_cache_bytes)
            .div_ceil(MIB);
        let worker_mib = u64::from(self.runtime.max_memory_mb)
            + SANDBOX_RSS_OVERHEAD_MIB as u64
            + (MAX_ZIP_BYTES as u64).div_ceil(MIB);
        let required_mib =
            self.runtime.max_isolates as u64 * worker_mib + GATEWAY_RESERVE_MIB + cache_excess_mib;
        if limit_bytes / MIB < required_mib {
            return Err(Error::InvalidArgument(format!(
                "gw-function cgroup memory limit is {} MiB; requires at least {required_mib} MiB for runtime.max_isolates, runtime.max_memory_mb and runtime.code_cache_bytes",
                limit_bytes / MIB,
            ).into()));
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        self.base
            .validate_with_max_active(&BaseSpec::FUNCTION, self.max_active_requests)?;
        self.authz.validate()?;
        self.auth.to_auth_config()?;
        self.runtime_policy().validate()?;
        if self.runtime.max_isolates >= self.max_blocking_workers {
            return Err(Error::InvalidArgument(
                "runtime.max_isolates must be less than max_blocking_workers".into(),
            ));
        }
        if !(1..=256).contains(&self.runtime.max_async_workers) {
            return Err(Error::InvalidArgument(
                "runtime.max_async_workers must be between 1 and 256".into(),
            ));
        }
        if self.region.is_empty() || self.region.len() > 64 {
            return Err(Error::InvalidArgument("invalid AWS region".into()));
        }
        if !(1..=512).contains(&self.max_connections)
            || !(1..=512).contains(&self.max_active_requests)
            || !(1..=128).contains(&self.max_blocking_workers)
            || self.max_payload_bytes > self.max_body_bytes
            || !(self.runtime.max_timeout_seconds..=598).contains(&self.request_timeout_seconds)
            || self.base.drain_timeout_seconds < self.request_timeout_seconds + 2
            || !(1..=60).contains(&self.egress.connect_timeout_seconds)
            || !(1..=598).contains(&self.egress.request_timeout_seconds)
            || !(1024..=67_108_864).contains(&self.egress.max_response_bytes)
        {
            return Err(Error::InvalidArgument(
                BaseSpec::FUNCTION.invalid_limits_err.into(),
            ));
        }
        self.internal_gateways.validate(None)?;
        if let Some(url) = &self.id_vault_url {
            gateway_kit::http::IdVaultStsClient::validate_endpoint(url)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::FunctionGatewayConfig;

    #[test]
    fn id_vault_url_must_be_an_https_origin() {
        let mut config = FunctionGatewayConfig::default();
        for valid in ["https://gamja-id:8084", "https://gamja-id:8084/"] {
            config.id_vault_url = Some(valid.into());
            assert!(config.validate().is_ok(), "{valid} rejected");
        }
        for invalid in [
            "http://gamja-id:8084",
            "https://gamja-id:8084/v1",
            "gamja-id:8084",
            "",
        ] {
            config.id_vault_url = Some(invalid.into());
            assert!(config.validate().is_err(), "{invalid} accepted");
        }
    }

    #[test]
    fn container_memory_covers_workers_gateway_and_cache() {
        const MIB: u64 = 1 << 20;
        let mut config = FunctionGatewayConfig::default();
        assert!(config.validate_container_memory(None).is_ok());
        assert!(config.validate_container_memory(Some(2248 * MIB)).is_ok());
        let Err(error) = config.validate_container_memory(Some(2248 * MIB - 1)) else {
            panic!("undersized cgroup limit was accepted");
        };
        assert!(error.to_string().contains("requires at least 2248 MiB"));

        config.runtime.code_cache_bytes += MIB + 1;
        assert!(config.validate_container_memory(Some(2249 * MIB)).is_err());
        assert!(config.validate_container_memory(Some(2250 * MIB)).is_ok());
    }

    #[test]
    fn runtime_leaves_a_blocking_worker_available() {
        let mut config = FunctionGatewayConfig::default();
        assert!(config.validate().is_ok());
        config.runtime.max_isolates = config.max_blocking_workers;
        let Err(error) = config.validate() else {
            panic!("equal isolate and blocking worker limits were accepted");
        };
        assert!(
            error
                .to_string()
                .contains("runtime.max_isolates must be less than max_blocking_workers")
        );
    }
}
