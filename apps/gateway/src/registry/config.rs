//! Configuration for stateless `gamja-gw-registry` (TOML + environment overrides).

use gateway_kit::{
    BaseConfig, BaseConfigWire, BaseSpec, OriginSecurity, RuntimeLimits, TransferBounds,
    TransferLimits,
    config::{DEFAULT_REGION, MAX_IO_WORKER_THREADS, validate_region},
    loopback_addr,
};
use model::{DatasetId, Error, Result, env as gamja_env};
use serde::{Deserialize, Serialize};
use std::time::Duration;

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
            region: DEFAULT_REGION.to_owned(),
        }
    }
}

impl RegistryGatewayConfig {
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

    pub fn validate(&self) -> Result<()> {
        gateway_kit::http::IdVaultStsClient::validate_endpoint(&self.id_vault_url)?;
        self.authz
            .validate("invalid gamja-gw-registry authz configuration")?;
        self.origin_url()?;
        validate_region(&self.region)?;
        if !self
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
            .validate(MAX_IO_WORKER_THREADS, BaseSpec::REGISTRY.invalid_limits_err)?;
        self.base.validate(&BaseSpec::REGISTRY)
    }
}

gateway_kit::impl_gateway_config_spec!(
    RegistryGatewayConfig,
    BaseSpec::REGISTRY,
    env: [
        custom |cfg, env| {
            cfg.origin.apply_env(
                env,
                &[gamja_env::REGISTRY_PUBLIC_ORIGIN, gamja_env::PUBLIC_ORIGIN],
            )?;
        },
        str gamja_env::ID_VAULT_URL => id_vault_url,
        authz "GAMJA_REGISTRY_ROLE_CLAIM",
        str gamja_env::REGISTRY_REGION => region,
    ],
);
