//! Configuration for stateless `gamja-gw-registry` (TOML + environment overrides).

use contracts::validation::RejectUnknownFields;
use gateway_kit::{
    BaseConfig, BaseConfigWire, BaseSpec, EnvReader, OriginSecurity, RuntimeLimits, TransferBounds,
    TransferLimits, TransferLimitsWire, load_env, loopback_addr, read_config,
};
use model::{DatasetId, Error, Result, env as gamja_env};
use serde::{Deserialize, Serialize};
use std::{net::SocketAddr, path::Path, time::Duration};
use transport::BootstrapConfig;

const fn default_bind() -> SocketAddr {
    loopback_addr(5000)
}
// Admission rejects excess streams immediately. Allow a full 16-stream
// push/pull fan-out on a pooled edge connection by default.
const fn default_active() -> usize {
    16
}
const fn default_timeout_secs() -> u64 {
    60
}
const fn default_blob_bytes() -> u64 {
    5 * 1024 * 1024 * 1024
}
const fn default_patch_bytes() -> u64 {
    64 * 1024 * 1024
}
const fn default_manifest_bytes() -> usize {
    4 * 1024 * 1024
}
const fn default_manifest_memory() -> usize {
    32 * 1024 * 1024
}
const fn default_uploads() -> usize {
    1024
}
const fn default_ttl_secs() -> u64 {
    86_400
}
fn default_region() -> String {
    "us-east-1".to_owned()
}
/// Declarative authz bootstrap, staleness, and Role-First JWT claim settings for `gamja-gw-registry`.
pub type AuthzSettings = gateway_kit::RoleClaimAuthzSettings;

pub type BootstrapSettings = transport::BootstrapSettings;

pub type OidcSettings = auth::OidcVerifierSettings;

pub type AuthSettings = auth::VerifierAuthFileSettings;

/// Connection, stream-buffer, manifest, blob, and upload limits for `gamja-gw-registry`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct RegistryStorageLimits {
    #[serde(flatten)]
    pub stream: TransferLimits,
    pub max_blob_bytes: u64,
    pub max_patch_bytes: u64,
    pub max_manifest_bytes: usize,
    pub manifest_memory_bytes: usize,
    pub max_uploads: usize,
    pub upload_ttl_seconds: u64,
}

#[derive(Deserialize)]
struct RegistryStorageBoundsWire {
    #[serde(default = "default_blob_bytes")]
    max_blob_bytes: u64,
    #[serde(default = "default_patch_bytes")]
    max_patch_bytes: u64,
    #[serde(default = "default_manifest_bytes")]
    max_manifest_bytes: usize,
    #[serde(default = "default_manifest_memory")]
    manifest_memory_bytes: usize,
    #[serde(default = "default_uploads")]
    max_uploads: usize,
    #[serde(default = "default_ttl_secs")]
    upload_ttl_seconds: u64,
}

impl RegistryStorageBoundsWire {
    fn into_limits(self, stream: TransferLimitsWire) -> RegistryStorageLimits {
        RegistryStorageLimits {
            stream: stream.into_limits(default_active(), default_timeout_secs()),
            max_blob_bytes: self.max_blob_bytes,
            max_patch_bytes: self.max_patch_bytes,
            max_manifest_bytes: self.max_manifest_bytes,
            manifest_memory_bytes: self.manifest_memory_bytes,
            max_uploads: self.max_uploads,
            upload_ttl_seconds: self.upload_ttl_seconds,
        }
    }
}

impl Default for RegistryStorageLimits {
    fn default() -> Self {
        Self {
            stream: TransferLimits {
                max_active_requests: default_active(),
                request_timeout_seconds: default_timeout_secs(),
                ..TransferLimits::default()
            },
            max_blob_bytes: default_blob_bytes(),
            max_patch_bytes: default_patch_bytes(),
            max_manifest_bytes: default_manifest_bytes(),
            manifest_memory_bytes: default_manifest_memory(),
            max_uploads: default_uploads(),
            upload_ttl_seconds: default_ttl_secs(),
        }
    }
}

impl RegistryStorageLimits {
    pub fn stream_bounds(&self) -> TransferBounds {
        TransferBounds::standard(128, 32, 16, 86_400, self.max_blob_bytes, 1024u64.pow(4))
    }

    pub fn build_registry_config(&self, public_origin: String) -> registry::Config {
        let mut cfg = registry::Config::stateless(DatasetId::SYSTEM);
        cfg.public_origin = Some(public_origin);
        cfg.max_connections = self.stream.max_connections;
        cfg.max_active_requests = self.stream.max_active_requests;
        cfg.storage_workers = self.stream.storage_workers;
        cfg.stream_buffer_bytes = self.stream.stream_buffer_bytes;
        cfg.stream_buffer_count = self.stream.stream_buffer_count;
        cfg.request_timeout = Duration::from_secs(self.stream.request_timeout_seconds);
        cfg.max_blob_bytes = self.max_blob_bytes;
        cfg.max_patch_bytes = self.max_patch_bytes;
        cfg.max_manifest_bytes = self.max_manifest_bytes;
        cfg.manifest_memory_bytes = self.manifest_memory_bytes;
        cfg.max_uploads = self.max_uploads as u64;
        cfg.max_spool_bytes = self.stream.max_spool_bytes;
        cfg.upload_ttl = Duration::from_secs(self.upload_ttl_seconds);
        cfg
    }
}

fn default_vault_origin() -> String {
    "https://gamja-id:8084".to_owned()
}

/// Top-level configuration for `gamja-gw-registry`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(from = "RegistryGatewayConfigWire")]
pub struct RegistryGatewayConfig {
    #[serde(flatten)]
    pub base: BaseConfig,
    #[serde(flatten)]
    pub origin: OriginSecurity,
    #[serde(flatten)]
    pub runtime: RuntimeLimits,
    #[serde(flatten)]
    pub limits: RegistryStorageLimits,
    #[serde(default)]
    pub auth: AuthSettings,
    #[serde(default = "default_vault_origin")]
    pub id_vault_url: String,
    #[serde(default)]
    pub authz: AuthzSettings,
    /// AWS region for ECR SigV4 scope and canonical `arn:gamja:registry:{region}:...` ARNs.
    pub region: String,
}

#[derive(Deserialize)]
struct RegistryGatewayConfigWire {
    #[serde(flatten)]
    base: BaseConfigWire,
    #[serde(flatten)]
    origin: OriginSecurity,
    #[serde(flatten)]
    runtime: RuntimeLimits,
    #[serde(flatten)]
    stream: TransferLimitsWire,
    #[serde(flatten)]
    limits: RegistryStorageBoundsWire,
    #[serde(default)]
    auth: AuthSettings,
    #[serde(default = "default_vault_origin")]
    id_vault_url: String,
    #[serde(default)]
    authz: AuthzSettings,
    #[serde(default = "default_region")]
    region: String,
    #[serde(flatten)]
    _deny_unknown: RejectUnknownFields,
}

impl From<RegistryGatewayConfigWire> for RegistryGatewayConfig {
    fn from(w: RegistryGatewayConfigWire) -> Self {
        Self {
            base: w.base.into_base(default_bind()),
            origin: w.origin,
            runtime: w.runtime,
            limits: w.limits.into_limits(w.stream),
            auth: w.auth,
            id_vault_url: w.id_vault_url,
            authz: w.authz,
            region: w.region,
        }
    }
}

impl Default for RegistryGatewayConfig {
    fn default() -> Self {
        Self {
            base: BaseConfig::with_bind(default_bind()),
            origin: OriginSecurity::default(),
            runtime: RuntimeLimits::default(),
            limits: RegistryStorageLimits::default(),
            auth: AuthSettings::default(),
            id_vault_url: default_vault_origin(),
            authz: AuthzSettings::default(),
            region: default_region(),
        }
    }
}

impl RegistryGatewayConfig {
    pub fn read(path: &Path) -> Result<Self> {
        read_config(
            path,
            &BaseSpec::REGISTRY,
            |text| {
                toml::from_str(text)
                    .map_err(|_| Error::InvalidArgument(BaseSpec::REGISTRY.invalid_toml_err.into()))
            },
            |base, cfg| {
                cfg.authz.resolve_paths(base);
            },
            |cfg| cfg.apply_env_with(|k| std::env::var(k).ok()),
            Self::validate,
        )
    }

    pub fn from_env() -> Result<Self> {
        Self::from_env_with(|k| std::env::var(k).ok())
    }

    pub fn from_env_with(get: impl Fn(&str) -> Option<String>) -> Result<Self> {
        load_env(get, Self::apply_env_with, Self::validate)
    }

    fn apply_env_with(&mut self, get: impl Fn(&str) -> Option<String>) -> Result<()> {
        let env = EnvReader::new(get);
        self.base.apply_env(&env, &BaseSpec::REGISTRY)?;
        self.origin.apply_env(
            &env,
            &[gamja_env::REGISTRY_PUBLIC_ORIGIN, gamja_env::PUBLIC_ORIGIN],
        )?;
        env.set_str(gamja_env::ID_VAULT_URL, &mut self.id_vault_url);
        self.authz.apply_env(&env, "GAMJA_REGISTRY_ROLE_CLAIM")?;
        env.set_str(gamja_env::REGISTRY_REGION, &mut self.region);
        Ok(())
    }

    pub fn origin_url(&self) -> Result<url::Url> {
        self.origin.parse_origin(self.base.bind)
    }

    pub fn build_auth_config(&self) -> Result<auth::Config> {
        let network = auth::AuthNetworkConfig::from_parts(
            &self.origin.public_origin,
            self.origin.allow_insecure_loopback,
            None,
        )?;
        self.auth.to_auth_config(network)
    }

    pub fn build_registry_config(&self) -> registry::Config {
        self.limits
            .build_registry_config(self.origin.public_origin.clone())
    }

    pub fn build_bootstrap_config(&self) -> Result<BootstrapConfig> {
        self.base
            .build_bootstrap_config(BaseSpec::REGISTRY.service_name)
    }

    pub fn validate(&self) -> Result<()> {
        gateway_kit::http::IdVaultStsClient::validate_endpoint(&self.id_vault_url)?;
        self.authz
            .validate("invalid gamja-gw-registry authz configuration")?;
        self.origin_url()?;
        if self.region.is_empty()
            || self.region.len() > 64
            || !self
                .region
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(Error::InvalidArgument("invalid AWS region".into()));
        }
        self.build_auth_config()?;
        self.limits.stream.validate(
            &self.limits.stream_bounds(),
            BaseSpec::REGISTRY.invalid_limits_err,
        )?;
        self.build_registry_config().validate()?;
        self.origin.check_edge_origin(
            self.base.bind,
            "non-loopback gamja-gw-registry requires an HTTPS public_origin",
        )?;
        self.runtime
            .validate(64, BaseSpec::REGISTRY.invalid_limits_err)?;
        self.base.validate(&BaseSpec::REGISTRY)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn io_worker_threads_is_backward_compatible_and_validated() {
        let base_cfg: RegistryGatewayConfig = toml::from_str("").unwrap();
        assert!(base_cfg.runtime.io_worker_threads.is_none());
        assert_eq!(base_cfg.base.bind, default_bind());
        assert_eq!(base_cfg.limits.stream.request_timeout_seconds, 60);
        base_cfg.validate().unwrap();
        assert!(
            toml::from_str::<RegistryGatewayConfig>(
                "work_directory = \"/var/spool/gamja/registry\"\n"
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<RegistryGatewayConfig>("{}")
                .unwrap()
                .runtime
                .io_worker_threads
                .is_none()
        );
        let over: RegistryGatewayConfig = toml::from_str("io_worker_threads = 6\n").unwrap();
        assert_eq!(over.runtime.io_worker_threads, Some(6));
        over.validate().unwrap();
        assert_eq!(
            serde_json::from_str::<RegistryGatewayConfig>(r#"{"io_worker_threads":4}"#)
                .unwrap()
                .runtime
                .io_worker_threads,
            Some(4)
        );
        assert!(toml::from_str::<RegistryGatewayConfig>("unknown_field = 1\n").is_err());
        assert!(serde_json::from_str::<RegistryGatewayConfig>(r#"{"unknown_field":1}"#).is_err());
        for bad in [0, 65] {
            let mut cfg = RegistryGatewayConfig::default();
            cfg.runtime.io_worker_threads = Some(bad);
            assert!(cfg.validate().is_err());
        }
    }

    #[test]
    fn registry_domain_sub_configs_round_trip_and_validate() {
        let limits = RegistryStorageLimits {
            stream: TransferLimits {
                max_connections: 16,
                request_timeout_seconds: 90,
                ..TransferLimits::default()
            },
            ..RegistryStorageLimits::default()
        };
        let origin = OriginSecurity {
            public_origin: "https://reg.example.com".to_owned(),
            ..OriginSecurity::default()
        };
        let cfg = RegistryGatewayConfig {
            origin: origin.clone(),
            limits,
            ..RegistryGatewayConfig::default()
        };
        assert_eq!(cfg.origin, origin);
        assert_eq!(cfg.limits, limits);
        cfg.validate().unwrap();
        let serialized = toml::to_string(&cfg).unwrap();
        let reparsed: RegistryGatewayConfig = toml::from_str(&serialized).unwrap();
        assert_eq!(reparsed.origin, origin);
        assert_eq!(reparsed.limits, limits);
    }

    #[test]
    fn trusted_proxy_ips_or_cidrs_fail_boot_from_env_or_file() {
        for key in ["GAMJA_TRUSTED_PROXY_IPS", "GAMJA_TRUSTED_PROXY_CIDRS"] {
            let err = RegistryGatewayConfig::from_env_with(|k| match k {
                "GAMJA_REGISTRY_PUBLIC_ORIGIN" => Some("https://reg.example.com".into()),
                k if k == key => Some("10.0.0.0".into()),
                _ => None,
            })
            .expect_err("edge-fronted gw-registry must reject GAMJA_TRUSTED_PROXY_*");
            assert!(err.to_string().contains("PeerRole::Edge"), "{key}: {err}");
        }
        for file in [
            "public_origin = \"https://reg.example.com\"\ntrusted_proxy_ips = [\"10.0.0.1\"]\n",
            "public_origin = \"https://reg.example.com\"\ntrusted_proxy_cidrs = [\"10.0.0.0/8\"]\n",
        ] {
            let mut cfg: RegistryGatewayConfig = toml::from_str(file).unwrap();
            assert!(cfg.validate().is_err(), "{file}");
            let err = cfg
                .apply_env_with(|_| None)
                .expect_err("edge-fronted gw-registry must reject file trusted proxies");
            assert!(err.to_string().contains("PeerRole::Edge"), "{file}: {err}");
        }
    }
}
