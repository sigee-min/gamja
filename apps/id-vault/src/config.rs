//! Configuration for `gamja-id` (`apps/id-vault`, `:8084` HTTP + `:9090` probes).

use gateway_kit::{
    BaseConfig, BaseConfigWire, BaseSpec, EnvReader, RuntimeLimits, default_connections,
    default_public_origin, default_workers, load_env, loopback_addr, read_config,
    resolve_relative_path,
};
use model::{Error, Result, env as gamja_env, fs::read_text};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use transport::BootstrapConfig;
use zeroize::Zeroizing;

pub type BootstrapSettings = transport::BootstrapSettings;

const DEFAULT_PORT: u16 = 8084;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct IdVaultAppConfig {
    pub issuer: String,
    pub region: String,
    /// Public origin of the `/auth/*` front door (`GAMJA_PUBLIC_ORIGIN`); CSRF/Origin checks on
    /// login, DAV-credential, and static-key routes compare against it.
    pub public_origin: String,
    /// Verifier-only `[auth]` settings (OIDC verifier); bootstrap seeding stays with console.
    pub auth: auth::VerifierAuthFileSettings,
    pub auto_unseal_key: Option<String>,
    pub auto_unseal_key_file: Option<PathBuf>,
    pub shamir_threshold: u8,
    pub shamir_shares: u8,
    pub admin_token: Option<String>,
    pub allow_loopback_webhooks: bool,
    pub max_connections: usize,
    pub max_blocking_workers: usize,
    pub io_worker_threads: Option<usize>,
    #[serde(
        flatten,
        deserialize_with = "BaseConfigWire::deserialize_without_planes::<DEFAULT_PORT, _>"
    )]
    pub base: BaseConfig,
}

impl Default for IdVaultAppConfig {
    fn default() -> Self {
        Self {
            base: BaseConfig::with_bind(loopback_addr(DEFAULT_PORT)),
            issuer: "http://127.0.0.1:8084".to_owned(),
            region: "us-east-1".to_owned(),
            public_origin: default_public_origin(),
            auth: auth::VerifierAuthFileSettings::default(),
            auto_unseal_key: None,
            auto_unseal_key_file: None,
            shamir_threshold: 1,
            shamir_shares: 1,
            admin_token: None,
            allow_loopback_webhooks: false,
            max_connections: default_connections(),
            max_blocking_workers: default_workers(),
            io_worker_threads: None,
        }
    }
}

impl IdVaultAppConfig {
    fn runtime_limits(&self) -> RuntimeLimits {
        RuntimeLimits {
            max_blocking_workers: self.max_blocking_workers,
            io_worker_threads: self.io_worker_threads,
        }
    }

    pub fn read(path: &Path) -> Result<Self> {
        read_config(
            path,
            &BaseSpec::ID_VAULT,
            |text| {
                toml::from_str(text)
                    .map_err(|_| Error::InvalidArgument(BaseSpec::ID_VAULT.invalid_toml_err.into()))
            },
            |base, cfg| {
                if let Some(ref mut p) = cfg.auto_unseal_key_file {
                    resolve_relative_path(base, p);
                }
                if let Some(boot) = &mut cfg.base.bootstrap {
                    if let Some(ref mut p) = boot.pki_dir {
                        resolve_relative_path(base, p);
                    }
                    if let Some(ref mut p) = boot.tls_dir {
                        resolve_relative_path(base, p);
                    }
                }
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
        let has_cluster_env = get(gamja_env::CONTROLLER).is_some_and(|v| !v.trim().is_empty())
            || get(gamja_env::AGENT).is_some_and(|v| !v.trim().is_empty());
        let env = EnvReader::new(get);
        self.base
            .apply_env_without_planes(&env, &BaseSpec::ID_VAULT)?;
        env.set_str("GAMJA_ID_VAULT_ISSUER", &mut self.issuer);
        env.set_str("GAMJA_ID_VAULT_REGION", &mut self.region);
        env.set_str(gamja_env::PUBLIC_ORIGIN, &mut self.public_origin);
        env.set_opt_str("GAMJA_ID_VAULT_UNSEAL_KEY", &mut self.auto_unseal_key);
        env.set_opt_path(
            "GAMJA_ID_VAULT_UNSEAL_KEY_FILE",
            &mut self.auto_unseal_key_file,
        );
        env.set_opt_str("GAMJA_ID_VAULT_ADMIN_TOKEN", &mut self.admin_token);
        env.set_parsed(
            "GAMJA_ID_VAULT_MAX_CONNECTIONS",
            &mut self.max_connections,
            "invalid GAMJA_ID_VAULT_MAX_CONNECTIONS",
        )?;
        env.set_parsed(
            "GAMJA_ID_VAULT_MAX_BLOCKING_WORKERS",
            &mut self.max_blocking_workers,
            "invalid GAMJA_ID_VAULT_MAX_BLOCKING_WORKERS",
        )?;
        if has_cluster_env && self.base.bootstrap.is_none() {
            self.base.bootstrap = Some(BootstrapSettings::default());
        }
        Ok(())
    }

    pub fn build_bootstrap_config(&self) -> Result<BootstrapConfig> {
        self.base
            .build_bootstrap_config(BaseSpec::ID_VAULT.service_name)
    }

    pub fn load_auto_unseal_key(&self) -> Result<Option<Zeroizing<String>>> {
        if let Some(raw) = &self.auto_unseal_key
            && !raw.trim().is_empty()
        {
            return Ok(Some(Zeroizing::new(raw.trim().to_owned())));
        }
        if let Some(path) = &self.auto_unseal_key_file {
            let txt = read_text(path, 4096)?;
            return Ok(Some(Zeroizing::new(txt.trim().to_owned())));
        }
        Ok(None)
    }

    /// Builds the `auth::Config` of the `/auth/*` front door from `public_origin` and `[auth]`.
    pub fn build_auth_config(&self) -> Result<auth::Config> {
        let network = auth::AuthNetworkConfig::from_parts(
            &self.public_origin,
            self.allow_loopback_webhooks,
            None,
        )?;
        self.auth.to_auth_config(network)
    }

    pub fn validate(&self) -> Result<()> {
        self.build_auth_config()?;
        if self.shamir_threshold == 0 || self.shamir_threshold > self.shamir_shares {
            return Err(Error::InvalidArgument(
                "shamir_threshold must be 1..=shamir_shares".into(),
            ));
        }
        if self.max_connections == 0 {
            return Err(Error::InvalidArgument(
                BaseSpec::ID_VAULT.invalid_limits_err.into(),
            ));
        }
        self.runtime_limits()
            .validate(128, BaseSpec::ID_VAULT.invalid_limits_err)?;
        self.base.validate(&BaseSpec::ID_VAULT)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flat_base_config_contract() -> std::result::Result<(), Box<dyn std::error::Error>> {
        gateway_kit::config::test_support::assert_base_config::<IdVaultAppConfig>(
            &BaseSpec::ID_VAULT,
            "127.0.0.1:8084",
            30,
            |s| Ok(toml::from_str(s)?),
            |cfg, get| cfg.apply_env_with(get),
        )
    }

    #[test]
    fn auth_front_door_uses_public_origin_and_verifier_only_auth_block() {
        let cfg = IdVaultAppConfig::from_env_with(|k| {
            (k == gamja_env::PUBLIC_ORIGIN).then(|| "https://gamja.example.com".to_owned())
        })
        .expect("env config");
        let auth = cfg.build_auth_config().expect("auth config");
        assert_eq!(
            auth.network.public_origin.origin().ascii_serialization(),
            "https://gamja.example.com"
        );
        // Bootstrap seeding stays with console: the `[auth]` block is verifier-only.
        let seeded = "[auth]\nbootstrap_admin_password_env = \"GAMJA_ADMIN_PW\"\n";
        assert!(toml::from_str::<IdVaultAppConfig>(seeded).is_err());
        let insecure = IdVaultAppConfig {
            public_origin: "http://gamja.example.com".to_owned(),
            ..IdVaultAppConfig::default()
        };
        assert!(insecure.validate().is_err());
    }
}
