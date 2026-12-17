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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flat_base_config_contract() -> std::result::Result<(), Box<dyn std::error::Error>> {
        gateway_kit::config::test_support::assert_base_config::<S3GatewayConfig>(
            &BaseSpec::S3,
            "127.0.0.1:9000",
            30,
            |s| Ok(toml::from_str(s)?),
            |cfg, get| cfg.apply_env_with(get),
        )
    }

    #[test]
    fn stack_signing_region_uses_gateway_settings() {
        let mut cfg: S3GatewayConfig = toml::from_str("region = 'eu-west-1'").unwrap();
        assert_eq!(cfg.region, "eu-west-1");
        cfg.apply_env_with(|name| (name == gamja_env::S3_REGION).then(|| "us-west-2".into()))
            .unwrap();
        assert_eq!(cfg.region, "us-west-2");
        cfg.region.clear();
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn kms_config_validation_rejects_non_loopback_http_even_with_allow_insecure_loopback() {
        for bad_endpoint in [
            "http://kms.example:8080",
            "http://10.0.0.1:8080",
            "http://169.254.169.254:80",
            "http://0.0.0.0:8080",
            "http://[::]:8080",
            "http://[::ffff:127.0.0.1]:8080",
            "http://localhost:8080",
            "http://127.0.0.1.evil.test:8080",
            "http://2130706433:8080",
            "http://127.0.0.1@kms.example:8080",
            "ftp://127.0.0.1:8080",
        ] {
            let err = S3GatewayConfig::from_env_with(|key| match key {
                "GAMJA_KMS_ENDPOINT" => Some(bad_endpoint.to_owned()),
                "GAMJA_ALLOW_INSECURE_LOOPBACK" => Some("true".to_owned()),
                _ => None,
            })
            .expect_err(&format!(
                "non-loopback/invalid KMS endpoint must be rejected: {bad_endpoint}"
            ));
            assert!(
                matches!(err, Error::InvalidArgument(_)),
                "expected InvalidArgument for {bad_endpoint}, got {err:?}"
            );
        }

        // GAMJA_ID_VAULT_URL fallback into KMS endpoint is subject to the exact same boundary.
        let vault_err = S3GatewayConfig::from_env_with(|key| match key {
            "GAMJA_ID_VAULT_URL" => Some("http://kms.example:8084".to_owned()),
            "GAMJA_ALLOW_INSECURE_LOOPBACK" => Some("true".to_owned()),
            _ => None,
        })
        .expect_err("non-loopback HTTP ID_VAULT_URL must be rejected");
        assert!(matches!(vault_err, Error::InvalidArgument(_)));

        // Legacy `allow_insecure_http` toggle under `[kms]` is permanently removed (deny_unknown_fields).
        assert!(
            toml::from_str::<S3GatewayConfig>(
                "[kms]\nendpoint = \"http://kms.example:8080\"\nallow_insecure_http = true\n"
            )
            .is_err()
        );

        // Loopback IP HTTP and any HTTPS endpoint pass static config validation.
        for ok_endpoint in [
            "http://127.0.0.1:8084",
            "http://127.0.0.2:8084",
            "http://[::1]:8084",
            "https://kms.example:8084",
            "https://gamja-id:8084",
        ] {
            let cfg = S3GatewayConfig::from_env_with(|key| match key {
                "GAMJA_KMS_ENDPOINT" => Some(ok_endpoint.to_owned()),
                "GAMJA_ALLOW_INSECURE_LOOPBACK" => Some("true".to_owned()),
                _ => None,
            })
            .unwrap_or_else(|e| panic!("endpoint {ok_endpoint} should validate: {e:?}"));
            assert_eq!(cfg.kms.endpoint.as_deref(), Some(ok_endpoint));
        }
    }

    #[test]
    fn trusted_proxy_ips_or_cidrs_fail_boot_from_env_or_file() {
        for key in ["GAMJA_TRUSTED_PROXY_IPS", "GAMJA_TRUSTED_PROXY_CIDRS"] {
            let err = S3GatewayConfig::from_env_with(|k| (k == key).then(|| "10.0.0.0".into()))
                .expect_err("edge-fronted gw-s3 must reject GAMJA_TRUSTED_PROXY_*");
            assert!(err.to_string().contains("PeerRole::Edge"), "{key}: {err}");
        }
        for file in [
            "[auth]\ntrusted_proxy_ips = [\"10.0.0.1\"]\n",
            "[auth]\ntrusted_proxy_cidrs = [\"10.0.0.0/8\"]\n",
        ] {
            let mut cfg: S3GatewayConfig = toml::from_str(file).unwrap();
            let err = cfg
                .validate()
                .expect_err("edge-fronted gw-s3 must reject parsed file trusted proxies");
            assert!(err.to_string().contains("PeerRole::Edge"), "{file}: {err}");
            let err = cfg
                .apply_env_with(|_| None)
                .expect_err("edge-fronted gw-s3 must reject file trusted proxies");
            assert!(err.to_string().contains("PeerRole::Edge"), "{file}: {err}");
        }
        S3GatewayConfig::from_env_with(|_| None).unwrap();
    }
}
