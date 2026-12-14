//! Configuration for stateless `gamja-gw-s3` (TOML + environment overrides).

use contracts::validation::RejectUnknownFields;
use gateway_kit::{
    BaseConfig, BaseConfigWire, BaseSpec, EnvReader, RuntimeLimits, TransferBounds, TransferLimits,
    TransferLimitsWire, default_timeout_secs, default_workers, load_env, loopback_addr,
    read_config,
};
use model::{Error, Result, env as gamja_env};
use serde::{Deserialize, Serialize};
use std::{net::SocketAddr, path::Path};
use transport::BootstrapConfig;

fn default_region() -> String {
    "us-east-1".to_owned()
}
const fn default_bind() -> SocketAddr {
    loopback_addr(9000)
}
const fn default_active_requests() -> usize {
    16
}
const fn default_object_bytes() -> u64 {
    5 * 1024 * 1024 * 1024
}
const fn default_multipart_uploads() -> usize {
    1024
}
const fn default_multipart_ttl_secs() -> u64 {
    3600
}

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

/// Identity authority configuration for `gamja-gw-s3`.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct S3AuthAccessConfig {
    #[serde(default)]
    pub auth: AuthSettings,
}

impl S3AuthAccessConfig {
    pub fn validate(&self) -> Result<()> {
        self.auth.to_auth_config()?;
        Ok(())
    }
}

/// Connection, worker, stream-buffer, object-size, and multipart limits for `gamja-gw-s3`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct S3TransferLimits {
    #[serde(flatten)]
    pub stream: TransferLimits,
    pub read_workers: usize,
    pub max_object_bytes: u64,
    pub max_multipart_uploads: usize,
    pub multipart_ttl_seconds: u64,
}

#[derive(Deserialize)]
struct S3TransferBoundsWire {
    #[serde(default = "default_workers")]
    read_workers: usize,
    #[serde(default = "default_object_bytes")]
    max_object_bytes: u64,
    #[serde(default = "default_multipart_uploads")]
    max_multipart_uploads: usize,
    #[serde(default = "default_multipart_ttl_secs")]
    multipart_ttl_seconds: u64,
}

impl S3TransferBoundsWire {
    fn into_limits(self, stream: TransferLimitsWire) -> S3TransferLimits {
        S3TransferLimits {
            stream: stream.into_limits(default_active_requests(), default_timeout_secs()),
            read_workers: self.read_workers,
            max_object_bytes: self.max_object_bytes,
            max_multipart_uploads: self.max_multipart_uploads,
            multipart_ttl_seconds: self.multipart_ttl_seconds,
        }
    }
}

impl Default for S3TransferLimits {
    fn default() -> Self {
        Self {
            stream: TransferLimits {
                max_active_requests: default_active_requests(),
                ..TransferLimits::default()
            },
            read_workers: default_workers(),
            max_object_bytes: default_object_bytes(),
            max_multipart_uploads: default_multipart_uploads(),
            multipart_ttl_seconds: default_multipart_ttl_secs(),
        }
    }
}

impl S3TransferLimits {
    pub fn validate(&self, err_msg: &'static str) -> Result<()> {
        let bounds =
            TransferBounds::standard(256, 64, 64, u64::MAX, self.max_object_bytes, u64::MAX);
        self.stream.validate(&bounds, err_msg)?;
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
#[serde(from = "S3GatewayConfigWire")]
pub struct S3GatewayConfig {
    pub region: String,
    #[serde(flatten)]
    pub base: BaseConfig,
    #[serde(flatten)]
    pub runtime: RuntimeLimits,
    #[serde(flatten)]
    pub access: S3AuthAccessConfig,
    #[serde(default)]
    pub authz: AuthzSettings,
    #[serde(default, skip_serializing_if = "KmsSettings::is_empty")]
    pub kms: KmsSettings,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub function_endpoint: Option<String>,
    #[serde(flatten)]
    pub limits: S3TransferLimits,
}

#[derive(Deserialize)]
struct S3GatewayConfigWire {
    #[serde(default = "default_region")]
    region: String,
    #[serde(flatten)]
    base: BaseConfigWire,
    #[serde(flatten)]
    runtime: RuntimeLimits,
    #[serde(flatten)]
    access: S3AuthAccessConfig,
    #[serde(default)]
    authz: AuthzSettings,
    #[serde(default)]
    kms: KmsSettings,
    #[serde(default)]
    function_endpoint: Option<String>,
    #[serde(flatten)]
    stream: TransferLimitsWire,
    #[serde(flatten)]
    limits: S3TransferBoundsWire,
    #[serde(flatten)]
    _deny_unknown: RejectUnknownFields,
}

impl From<S3GatewayConfigWire> for S3GatewayConfig {
    fn from(w: S3GatewayConfigWire) -> Self {
        Self {
            region: w.region,
            base: w.base.into_base(default_bind()),
            runtime: w.runtime,
            access: w.access,
            authz: w.authz,
            kms: w.kms,
            function_endpoint: w.function_endpoint,
            limits: w.limits.into_limits(w.stream),
        }
    }
}

impl Default for S3GatewayConfig {
    fn default() -> Self {
        Self {
            region: default_region(),
            base: BaseConfig::with_bind(default_bind()),
            runtime: RuntimeLimits::default(),
            access: S3AuthAccessConfig::default(),
            authz: AuthzSettings::default(),
            kms: KmsSettings::default(),
            function_endpoint: None,
            limits: S3TransferLimits::default(),
        }
    }
}

impl S3GatewayConfig {
    pub fn read(path: &Path) -> Result<Self> {
        read_config(
            path,
            &BaseSpec::S3,
            |text| {
                toml::from_str(text)
                    .map_err(|_| Error::InvalidArgument(BaseSpec::S3.invalid_toml_err.into()))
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
        self.base.apply_env(&env, &BaseSpec::S3)?;
        env.set_str(gamja_env::S3_REGION, &mut self.region);
        self.authz.apply_env(&env)?;
        env.apply_edge_origin_env(
            &[gamja_env::PUBLIC_ORIGIN],
            &mut self.access.auth.public_origin,
            &mut self.access.auth.allow_insecure_loopback,
            &self.access.auth.trusted_proxy_ips,
            &self.access.auth.trusted_proxy_cidrs,
        )?;
        env.set_parsed(
            "GAMJA_S3_MAX_CONNECTIONS",
            &mut self.limits.stream.max_connections,
            "invalid GAMJA_S3_MAX_CONNECTIONS",
        )?;
        self.kms.apply_env(&env)?;
        env.set_opt_str(gamja_env::S3_FUNCTION_ENDPOINT, &mut self.function_endpoint);
        Ok(())
    }

    pub fn build_bootstrap_config(&self) -> Result<BootstrapConfig> {
        self.base.build_bootstrap_config(BaseSpec::S3.service_name)
    }

    pub fn validate(&self) -> Result<()> {
        if self.region.trim().is_empty() || self.region.len() > 64 {
            return Err(Error::InvalidArgument("invalid AWS region".into()));
        }
        self.authz.validate()?;
        self.access.validate()?;
        self.kms.validate()?;
        self.limits.validate(BaseSpec::S3.invalid_limits_err)?;
        self.runtime.validate(64, BaseSpec::S3.invalid_limits_err)?;
        self.base.validate(&BaseSpec::S3)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn io_worker_threads_is_backward_compatible_and_validated() {
        let legacy: S3GatewayConfig = toml::from_str("").unwrap();
        assert!(legacy.runtime.io_worker_threads.is_none());
        assert_eq!(legacy.base.bind, default_bind());
        assert_eq!(legacy.limits.stream.max_active_requests, 16);
        legacy.validate().unwrap();
        assert!(
            serde_json::from_str::<S3GatewayConfig>("{}")
                .unwrap()
                .runtime
                .io_worker_threads
                .is_none()
        );
        let over: S3GatewayConfig = toml::from_str("io_worker_threads = 6\n").unwrap();
        assert_eq!(over.runtime.io_worker_threads, Some(6));
        over.validate().unwrap();
        assert_eq!(
            serde_json::from_str::<S3GatewayConfig>(r#"{"io_worker_threads":4}"#)
                .unwrap()
                .runtime
                .io_worker_threads,
            Some(4)
        );
        assert!(toml::from_str::<S3GatewayConfig>("unknown_field = 1\n").is_err());
        assert!(serde_json::from_str::<S3GatewayConfig>(r#"{"unknown_field":1}"#).is_err());
        for bad in [0, 65] {
            let mut cfg = S3GatewayConfig::default();
            cfg.runtime.io_worker_threads = Some(bad);
            assert!(cfg.validate().is_err());
        }
    }

    #[test]
    fn s3_domain_sub_configs_validate_and_round_trip() {
        let mut limits = S3TransferLimits::default();
        limits.validate("bad").unwrap();
        limits.stream.max_connections = 0;
        assert!(limits.validate("bad").is_err());

        let custom = S3TransferLimits {
            stream: TransferLimits {
                max_connections: 32,
                max_active_requests: 8,
                ..TransferLimits::default()
            },
            ..S3TransferLimits::default()
        };
        let cfg = S3GatewayConfig {
            limits: custom,
            ..S3GatewayConfig::default()
        };
        assert_eq!(cfg.limits, custom);
        cfg.validate().unwrap();
        let serialized = toml::to_string(&cfg).unwrap();
        let reparsed: S3GatewayConfig = toml::from_str(&serialized).unwrap();
        assert_eq!(reparsed.limits, custom);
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
