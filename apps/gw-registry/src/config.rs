//! Configuration for stateless `gamja-gw-registry` (TOML + environment overrides).

use gateway_kit::{
    BaseConfig, BaseConfigWire, BaseSpec, EnvReader, OriginSecurity, RuntimeLimits, TransferBounds,
    TransferLimits, load_env, loopback_addr, read_config,
};
use model::{DatasetId, Error, Result, env as gamja_env};
use serde::{Deserialize, Serialize};
use std::{path::Path, time::Duration};
use transport::BootstrapConfig;

const DEFAULT_PORT: u16 = 5000;

/// Declarative authz bootstrap, staleness, and Role-First JWT claim settings for `gamja-gw-registry`.
pub type AuthzSettings = gateway_kit::RoleClaimAuthzSettings;

pub type BootstrapSettings = transport::BootstrapSettings;

pub type OidcSettings = auth::OidcVerifierSettings;

pub type AuthSettings = auth::VerifierAuthFileSettings;

/// Manifest, blob, and upload limits for `gamja-gw-registry`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct RegistryStorageLimits {
    pub max_blob_bytes: u64,
    pub max_patch_bytes: u64,
    pub max_manifest_bytes: usize,
    pub manifest_memory_bytes: usize,
    pub max_uploads: usize,
    pub upload_ttl_seconds: u64,
}

impl Default for RegistryStorageLimits {
    fn default() -> Self {
        Self {
            max_blob_bytes: 5 * 1024 * 1024 * 1024,
            max_patch_bytes: 64 * 1024 * 1024,
            max_manifest_bytes: 4 * 1024 * 1024,
            manifest_memory_bytes: 32 * 1024 * 1024,
            max_uploads: 1024,
            upload_ttl_seconds: 86_400,
        }
    }
}

impl RegistryStorageLimits {
    pub fn stream_bounds(&self) -> TransferBounds {
        TransferBounds::standard(128, 32, 16, 86_400, self.max_blob_bytes, 1024u64.pow(4))
    }

    pub fn build_registry_config(
        &self,
        stream: &TransferLimits<16, 60>,
        public_origin: String,
    ) -> registry::Config {
        let mut cfg = registry::Config::stateless(DatasetId::SYSTEM);
        cfg.public_origin = Some(public_origin);
        cfg.max_connections = stream.max_connections;
        cfg.max_active_requests = stream.max_active_requests;
        cfg.storage_workers = stream.storage_workers;
        cfg.stream_buffer_bytes = stream.stream_buffer_bytes;
        cfg.stream_buffer_count = stream.stream_buffer_count;
        cfg.request_timeout = Duration::from_secs(stream.request_timeout_seconds);
        cfg.max_blob_bytes = self.max_blob_bytes;
        cfg.max_patch_bytes = self.max_patch_bytes;
        cfg.max_manifest_bytes = self.max_manifest_bytes;
        cfg.manifest_memory_bytes = self.manifest_memory_bytes;
        cfg.max_uploads = self.max_uploads as u64;
        cfg.max_spool_bytes = stream.max_spool_bytes;
        cfg.upload_ttl = Duration::from_secs(self.upload_ttl_seconds);
        cfg
    }
}

/// Top-level configuration for `gamja-gw-registry`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default)]
pub struct RegistryGatewayConfig {
    #[serde(flatten)]
    pub origin: OriginSecurity,
    #[serde(flatten)]
    pub runtime: RuntimeLimits,
    #[serde(flatten)]
    pub limits: RegistryStorageLimits,
    pub auth: AuthSettings,
    pub id_vault_url: String,
    pub authz: AuthzSettings,
    /// AWS region for ECR SigV4 scope and canonical `arn:gamja:registry:{region}:...` ARNs.
    pub region: String,
    #[serde(flatten)]
    pub stream: TransferLimits<16, 60>,
    #[serde(
        flatten,
        deserialize_with = "BaseConfigWire::deserialize_strict::<DEFAULT_PORT, _>"
    )]
    pub base: BaseConfig,
}

impl Default for RegistryGatewayConfig {
    fn default() -> Self {
        Self {
            base: BaseConfig::with_bind(loopback_addr(DEFAULT_PORT)),
            stream: TransferLimits::default(),
            origin: OriginSecurity::default(),
            runtime: RuntimeLimits::default(),
            limits: RegistryStorageLimits::default(),
            auth: AuthSettings::default(),
            id_vault_url: "https://gamja-id:8084".to_owned(),
            authz: AuthzSettings::default(),
            region: "us-east-1".to_owned(),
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
            .build_registry_config(&self.stream, self.origin.public_origin.clone())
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
        self.stream.validate(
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
    fn flat_base_config_contract() -> std::result::Result<(), Box<dyn std::error::Error>> {
        gateway_kit::config::test_support::assert_base_config::<RegistryGatewayConfig>(
            &BaseSpec::REGISTRY,
            "127.0.0.1:5000",
            30,
            |s| Ok(toml::from_str(s)?),
            |cfg, get| cfg.apply_env_with(get),
        )
    }

    #[test]
    fn io_worker_threads_is_backward_compatible_and_validated() {
        let base_cfg: RegistryGatewayConfig = toml::from_str("").unwrap();
        assert!(base_cfg.runtime.io_worker_threads.is_none());
        assert_eq!(base_cfg.base.bind, loopback_addr(DEFAULT_PORT));
        assert_eq!(base_cfg.stream.request_timeout_seconds, 60);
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
        let stream = TransferLimits {
            max_connections: 16,
            request_timeout_seconds: 90,
            ..TransferLimits::default()
        };
        let origin = OriginSecurity {
            public_origin: "https://reg.example.com".to_owned(),
            ..OriginSecurity::default()
        };
        let cfg = RegistryGatewayConfig {
            origin: origin.clone(),
            stream,
            ..RegistryGatewayConfig::default()
        };
        assert_eq!(cfg.origin, origin);
        assert_eq!(cfg.stream, stream);
        cfg.validate().unwrap();
        let serialized = toml::to_string(&cfg).unwrap();
        let reparsed: RegistryGatewayConfig = toml::from_str(&serialized).unwrap();
        assert_eq!(reparsed.origin, origin);
        assert_eq!(reparsed.stream, stream);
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
