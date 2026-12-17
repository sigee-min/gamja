//! Configuration for stateless `gamja-gw-s3` (TOML + environment overrides).

use gateway_kit::{
    BaseConfig, BaseConfigWire, BaseSpec, EnvReader, GatewayConfigSpec, RuntimeLimits,
    TransferBounds, TransferLimits, apply_origin_auth_env, default_workers, loopback_addr,
};
use model::{Error, Result, env as gamja_env};
use serde::{Deserialize, Serialize};
use std::path::Path;

const DEFAULT_PORT: u16 = 9000;

/// Optional `gamja-id` KMS endpoint & credentials for S3 `SSE-KMS` (`aws:kms`).
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct KmsSettings {
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default)]
    pub default_key_id: Option<String>,
    #[serde(default)]
    pub access_key_id: Option<String>,
    #[serde(default)]
    pub secret_access_key: Option<contracts::SecretString>,
    #[serde(default)]
    pub session_token: Option<contracts::SecretString>,
}

impl KmsSettings {
    pub fn is_empty(&self) -> bool {
        self.endpoint.is_none()
            && self.region.is_none()
            && self.default_key_id.is_none()
            && self.access_key_id.is_none()
            && self.secret_access_key.is_none()
            && self.session_token.is_none()
    }

    pub fn apply_env<F: Fn(&str) -> Option<String>>(&mut self, env: &EnvReader<F>) -> Result<()> {
        env.set_opt_str(gamja_env::KMS_ENDPOINT, &mut self.endpoint);
        if self.endpoint.is_none() {
            env.set_opt_str(gamja_env::ID_VAULT_URL, &mut self.endpoint);
        }
        env.set_opt_str("GAMJA_KMS_REGION", &mut self.region);
        env.set_opt_str("GAMJA_KMS_DEFAULT_KEY_ID", &mut self.default_key_id);
        env.set_opt_str("GAMJA_KMS_ACCESS_KEY_ID", &mut self.access_key_id);
        let mut sk: Option<String> = None;
        env.set_opt_str("GAMJA_KMS_SECRET_ACCESS_KEY", &mut sk);
        if let Some(v) = sk {
            self.secret_access_key = Some(contracts::SecretString::new(v));
        }
        let mut st: Option<String> = None;
        env.set_opt_str("GAMJA_KMS_SESSION_TOKEN", &mut st);
        if let Some(v) = st {
            self.session_token = Some(contracts::SecretString::new(v));
        }
        Ok(())
    }

    /// Enforce the canonical cluster peer endpoint policy at config validation time:
    /// `https://` is allowed for any valid host, while plaintext `http://` is restricted
    /// strictly to loopback IP literals regardless of `GAMJA_ALLOW_INSECURE_LOOPBACK`.
    pub fn validate(&self) -> Result<()> {
        let Some(raw_ep) = self
            .endpoint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Ok(());
        };
        gateway_kit::http::parse_and_validate_cluster_endpoint(raw_ep, None)?;
        Ok(())
    }
}

/// Optional declarative authz bootstrap & staleness settings for `gamja-gw-s3`.
pub type AuthzSettings = gateway_kit::AuthzSettings;

/// Optional TOML bootstrap block (env `GAMJA_CONTROLLER` / `GAMJA_AGENT` takes precedence).
pub type BootstrapSettings = transport::BootstrapSettings;

/// Minimal authority settings so `gamja-gw-s3` can verify STS/OIDC/local-admin credentials
/// stored in `gamja-agent`'s shared `identity` namespace.
pub type AuthSettings = auth::OriginAuthFileSettings;

/// Worker, object-size, and multipart limits for `gamja-gw-s3`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct S3TransferLimits {
    pub read_workers: usize,
    pub max_object_bytes: u64,
    pub max_multipart_uploads: usize,
    pub multipart_ttl_seconds: u64,
}

impl Default for S3TransferLimits {
    fn default() -> Self {
        Self {
            read_workers: default_workers(),
            max_object_bytes: 5 * 1024 * 1024 * 1024,
            max_multipart_uploads: 1024,
            multipart_ttl_seconds: 3600,
        }
    }
}

impl S3TransferLimits {
    pub fn validate(&self, stream: &TransferLimits<16>, err_msg: &'static str) -> Result<()> {
        let bounds =
            TransferBounds::standard(256, 64, 64, u64::MAX, self.max_object_bytes, u64::MAX);
        stream.validate(&bounds, err_msg)?;
        if !(1..=64).contains(&self.read_workers)
            || self.max_object_bytes == 0
            || !(1..=8192).contains(&self.max_multipart_uploads)
            || self.multipart_ttl_seconds == 0
        {
            return Err(Error::InvalidArgument(err_msg.into()));
        }
        Ok(())
    }
}

/// Top-level configuration for `gamja-gw-s3`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default)]
pub struct S3GatewayConfig {
    pub region: String,
    #[serde(flatten)]
    pub runtime: RuntimeLimits,
    pub auth: AuthSettings,
    pub authz: AuthzSettings,
    #[serde(skip_serializing_if = "KmsSettings::is_empty")]
    pub kms: KmsSettings,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub function_endpoint: Option<String>,
    #[serde(flatten)]
    pub limits: S3TransferLimits,
    #[serde(flatten)]
    pub stream: TransferLimits<16>,
    #[serde(
        flatten,
        deserialize_with = "BaseConfigWire::deserialize_strict::<DEFAULT_PORT, _>"
    )]
    pub base: BaseConfig,
}

impl Default for S3GatewayConfig {
    fn default() -> Self {
        Self {
            region: "us-east-1".to_owned(),
            base: BaseConfig::with_bind(loopback_addr(DEFAULT_PORT)),
            stream: TransferLimits::default(),
            runtime: RuntimeLimits::default(),
            auth: AuthSettings::default(),
            authz: AuthzSettings::default(),
            kms: KmsSettings::default(),
            function_endpoint: None,
            limits: S3TransferLimits::default(),
        }
    }
}

impl S3GatewayConfig {
    pub fn validate(&self) -> Result<()> {
        if self.region.trim().is_empty() || self.region.len() > 64 {
            return Err(Error::InvalidArgument("invalid AWS region".into()));
        }
        self.authz.validate()?;
        self.auth.to_auth_config()?;
        self.kms.validate()?;
        self.limits
            .validate(&self.stream, BaseSpec::S3.invalid_limits_err)?;
        self.runtime.validate(64, BaseSpec::S3.invalid_limits_err)?;
        self.base.validate(&BaseSpec::S3)
    }
}

impl GatewayConfigSpec for S3GatewayConfig {
    const SPEC: BaseSpec = BaseSpec::S3;

    fn base(&self) -> &BaseConfig {
        &self.base
    }

    fn base_mut(&mut self) -> &mut BaseConfig {
        &mut self.base
    }

    fn resolve_paths(&mut self, base_dir: &Path) {
        self.authz.resolve_paths(base_dir);
    }

    fn apply_service_env<F: Fn(&str) -> Option<String>>(
        &mut self,
        env: &EnvReader<F>,
    ) -> Result<()> {
        env.set_str(gamja_env::S3_REGION, &mut self.region);
        self.authz.apply_env(env)?;
        apply_origin_auth_env(env, &mut self.auth)?;
        env.set_parsed(
            "GAMJA_S3_MAX_CONNECTIONS",
            &mut self.stream.max_connections,
            "invalid GAMJA_S3_MAX_CONNECTIONS",
        )?;
        self.kms.apply_env(env)?;
        env.set_opt_str(gamja_env::S3_FUNCTION_ENDPOINT, &mut self.function_endpoint);
        Ok(())
    }

    fn validate_config(&self) -> Result<()> {
        self.validate()
    }
}
