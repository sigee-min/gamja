//! Configuration for standalone `gamja-autopilot` (TOML + env overrides on `gateway_kit::BaseConfig`).

use autopilot::{
    AutopilotConfig, DEFAULT_DEEP_MODEL, DEFAULT_FAST_MODEL, DEFAULT_OPENAI_COMPAT_BASE_URL,
    DEFAULT_OPENROUTER_BASE_URL, DEFAULT_REPLICA_LEASE_TTL_MS, LlmProvider, SecretString,
    is_explicit_local_url,
};
use gateway_kit::{
    BaseConfig, BaseConfigWire, BaseSpec, EnvReader, GatewayConfig, load_env, loopback_addr,
    parse_bool_env, read_config, resolve_relative_path, split_csv_entries,
};
use model::{Error, Result, env};
use serde::{Deserialize, Serialize};
use std::path::Path;
use transport::{BootstrapConfig, BootstrapMode, BootstrapSettings};

const DEFAULT_POLL_INTERVAL_MS: u64 = 2_000;

const DEFAULT_PORT: u16 = 8082;

/// Top-level configuration for standalone `gamja-autopilot` (`:8082` mTLS API + `:9090` probes/metrics).
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default)]
pub struct AutopilotAppConfig {
    #[serde(
        flatten,
        deserialize_with = "BaseConfigWire::deserialize_strict::<DEFAULT_PORT, _>"
    )]
    pub base: BaseConfig,
    pub event_poll_interval_ms: u64,
    pub replica_lease_ttl_ms: u64,
    pub ai: AutopilotConfig,
}

impl Default for AutopilotAppConfig {
    fn default() -> Self {
        Self {
            base: BaseConfig::with_bind(loopback_addr(DEFAULT_PORT)),
            event_poll_interval_ms: DEFAULT_POLL_INTERVAL_MS,
            replica_lease_ttl_ms: DEFAULT_REPLICA_LEASE_TTL_MS,
            ai: AutopilotConfig::default(),
        }
    }
}

impl GatewayConfig for AutopilotAppConfig {
    fn read(path: &Path) -> Result<Self> {
        Self::read(path)
    }

    fn from_env() -> Result<Self> {
        Self::from_env()
    }

    fn validate(&self) -> Result<()> {
        self.validate()
    }
}

impl AutopilotAppConfig {
    /// Load TOML config from `path`, apply environment overrides, and validate.
    pub fn read(path: &Path) -> Result<Self> {
        read_config(
            path,
            &BaseSpec::AUTOPILOT,
            Self::parse_str,
            |base_dir, cfg| {
                if let Some(boot) = &mut cfg.base.bootstrap {
                    if let Some(ref mut p) = boot.pki_dir {
                        resolve_relative_path(base_dir, p);
                    }
                    if let Some(ref mut p) = boot.tls_dir {
                        resolve_relative_path(base_dir, p);
                    }
                }
            },
            |cfg| cfg.apply_env_with(|k| std::env::var(k).ok()),
            Self::validate,
        )
    }

    /// Parse TOML config string without applying env overrides.
    pub fn parse_str(text: &str) -> Result<Self> {
        toml::from_str(text)
            .map_err(|e| Error::invalid_input(BaseSpec::AUTOPILOT.invalid_toml_err, e))
    }

    /// Load configuration purely from process environment variables.
    pub fn from_env() -> Result<Self> {
        Self::from_env_with(|k| std::env::var(k).ok())
    }

    /// Deterministic environment-based loader for unit tests.
    pub fn from_env_with(get: impl Fn(&str) -> Option<String>) -> Result<Self> {
        load_env(get, Self::apply_env_with, Self::validate)
    }

    /// Apply environment variable overrides onto an existing configuration.
    pub fn apply_env_with(&mut self, get: impl Fn(&str) -> Option<String>) -> Result<()> {
        let env = EnvReader::new(get);
        self.base.apply_env(&env, &BaseSpec::AUTOPILOT)?;
        // Preserve node_id override when controller seeds came from TOML instead of GAMJA_CONTROLLER.
        if let Some(boot) = &mut self.base.bootstrap
            && let Some(node_id) = env.get(env::NODE_ID).or_else(|| env.get("HOSTNAME"))
        {
            boot.node_id = Some(node_id);
        }
        env.set_parsed(
            "GAMJA_AUTOPILOT_EVENT_POLL_INTERVAL_MS",
            &mut self.event_poll_interval_ms,
            "invalid GAMJA_AUTOPILOT_EVENT_POLL_INTERVAL_MS",
        )?;
        env.set_parsed(
            "GAMJA_AUTOPILOT_LEASE_TTL_MS",
            &mut self.replica_lease_ttl_ms,
            "invalid GAMJA_AUTOPILOT_LEASE_TTL_MS",
        )?;
        apply_ai_env(&mut self.ai, &env)
    }

    /// Validate all configuration invariants before starting listeners or background tasks.
    pub fn validate(&self) -> Result<()> {
        if self.event_poll_interval_ms == 0 || self.event_poll_interval_ms > 3_600_000 {
            return Err(Error::InvalidArgument(
                "autopilot event_poll_interval_ms must be in 1..=3600000".into(),
            ));
        }
        if !(50..=300_000).contains(&self.replica_lease_ttl_ms) {
            return Err(Error::InvalidArgument(
                "autopilot replica_lease_ttl_ms must be in 50..=300000".into(),
            ));
        }
        self.base.validate(&BaseSpec::AUTOPILOT)?;
        let _ = self.build_bootstrap_config()?;
        self.ai.validate().map_err(|_| {
            Error::InvalidArgument("invalid GAMJA_AI_* autopilot configuration".into())
        })?;
        Ok(())
    }

    /// Resolve cluster bootstrap config (`GAMJA_CONTROLLER` + K8s SA `/v1/ctrl/enroll-k8s` or join token).
    ///
    /// Fails closed if bootstrap is unconfigured or points to controller-free direct mode, because
    /// `gamja-autopilot` requires a live controller connection, cluster mTLS PKI, and durable
    /// `_gamja.autopilot.*` platform tables.
    pub fn build_bootstrap_config(&self) -> Result<BootstrapConfig> {
        let mut cfg = self
            .base
            .build_bootstrap_config(BaseSpec::AUTOPILOT.service_name)?;
        match &mut cfg.mode {
            BootstrapMode::Cluster {
                controller_seeds,
                dns_names,
                ip_addrs,
                node_id,
                ..
            }
            | BootstrapMode::ClusterK8s {
                controller_seeds,
                dns_names,
                ip_addrs,
                node_id,
                ..
            } => {
                if controller_seeds.is_empty()
                    || controller_seeds
                        .iter()
                        .any(|seed| !seed.trim().starts_with("https://"))
                {
                    return Err(Error::InvalidArgument(
                        "autopilot controller_seeds must be non-empty https:// origins".into(),
                    ));
                }
                if let Ok(raw_dns) = std::env::var(env::CERT_DNS) {
                    for entry in split_csv_entries(&raw_dns) {
                        if !dns_names.contains(&entry) {
                            dns_names.push(entry);
                        }
                    }
                }
                if !node_id.is_empty() && !dns_names.contains(node_id) {
                    dns_names.push(node_id.clone());
                }
                if !self.base.bind.ip().is_unspecified() {
                    let ip = self.base.bind.ip().to_string();
                    if !ip_addrs.contains(&ip) {
                        ip_addrs.push(ip);
                    }
                }
                if ip_addrs.is_empty() {
                    ip_addrs.push("127.0.0.1".to_owned());
                }
                Ok(cfg)
            }
            BootstrapMode::DirectAgent { .. } => Err(Error::InvalidArgument(
                "gamja-autopilot requires cluster mode (GAMJA_CONTROLLER) with mTLS PKI and durable platform tables".into(),
            )),
        }
    }

    /// Effective node identifier for lease ownership.
    pub fn effective_node_id(&self) -> String {
        self.base
            .bootstrap
            .as_ref()
            .and_then(|b| b.node_id.clone())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| BaseSpec::AUTOPILOT.service_name.to_owned())
    }

    /// Convenience helper for setting cluster bootstrap settings programmatically.
    pub fn with_bootstrap(mut self, bootstrap: BootstrapSettings) -> Self {
        self.base.bootstrap = Some(bootstrap);
        self
    }
}

fn apply_ai_env<F: Fn(&str) -> Option<String>>(
    cfg: &mut AutopilotConfig,
    env: &EnvReader<F>,
) -> Result<()> {
    apply_ai_provider_and_models(cfg, env)?;
    apply_ai_auth_and_limits(cfg, env)?;
    cfg.apply_decision_ai_env(env.getter())
        .map_err(|_| Error::InvalidArgument("invalid GAMJA_DECISION_AI_* configuration".into()))?;
    Ok(())
}

fn apply_ai_provider_and_models<F: Fn(&str) -> Option<String>>(
    cfg: &mut AutopilotConfig,
    env: &EnvReader<F>,
) -> Result<()> {
    let mut provider_changed = false;
    if let Some(raw_provider) = env.get("GAMJA_AI_PROVIDER") {
        let parsed = match raw_provider.to_ascii_lowercase().as_str() {
            "openrouter" => LlmProvider::OpenRouter,
            "openai_compat" | "openai-compat" | "openai" | "ollama" | "vllm" => {
                LlmProvider::OpenAiCompat
            }
            _ => {
                return Err(Error::InvalidArgument(
                    "unsupported GAMJA_AI_PROVIDER".into(),
                ));
            }
        };
        provider_changed = cfg.provider != parsed;
        cfg.provider = parsed;
    }

    if let Some(base_url) = env.get("GAMJA_AI_BASE_URL") {
        cfg.base_url = base_url;
    } else if provider_changed {
        cfg.base_url = match cfg.provider {
            LlmProvider::OpenAiCompat => DEFAULT_OPENAI_COMPAT_BASE_URL.to_owned(),
            LlmProvider::OpenRouter => DEFAULT_OPENROUTER_BASE_URL.to_owned(),
        };
    }

    if let Some(fast) = env.get("GAMJA_AI_FAST_MODEL") {
        cfg.fast_model = fast;
    } else if cfg.fast_model.trim().is_empty() {
        cfg.fast_model = DEFAULT_FAST_MODEL.to_owned();
    }

    if let Some(deep) = env.get("GAMJA_AI_DEEP_MODEL") {
        cfg.deep_model = deep;
    } else if cfg.deep_model.trim().is_empty() {
        cfg.deep_model = DEFAULT_DEEP_MODEL.to_owned();
    }
    Ok(())
}

fn apply_ai_auth_and_limits<F: Fn(&str) -> Option<String>>(
    cfg: &mut AutopilotConfig,
    env: &EnvReader<F>,
) -> Result<()> {
    if let Some(key) = env.get("GAMJA_AI_API_KEY") {
        cfg.api_key = Some(SecretString::new(key));
    }

    if let Some(local) = env.get("GAMJA_AI_ALLOW_KEYLESS_LOCAL") {
        cfg.allow_keyless_local = parse_bool_env(&local)
            .map_err(|_| Error::InvalidArgument("invalid GAMJA_AI_ALLOW_KEYLESS_LOCAL".into()))?;
    } else if cfg.provider == LlmProvider::OpenAiCompat
        && cfg.api_key.is_none()
        && is_explicit_local_url(&cfg.base_url)
    {
        cfg.allow_keyless_local = true;
    }

    env.set_parsed(
        "GAMJA_AI_MAX_STEPS",
        &mut cfg.max_steps,
        "invalid GAMJA_AI_MAX_STEPS",
    )?;
    env.set_parsed(
        "GAMJA_AI_COALESCE_WINDOW_SECS",
        &mut cfg.coalesce_window_secs,
        "invalid GAMJA_AI_COALESCE_WINDOW_SECS",
    )?;
    env.set_parsed(
        "GAMJA_AI_REQUEST_TIMEOUT_SECS",
        &mut cfg.request_timeout_secs,
        "invalid GAMJA_AI_REQUEST_TIMEOUT_SECS",
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn flat_base_config_contract() -> std::result::Result<(), Box<dyn std::error::Error>> {
        gateway_kit::config::test_support::assert_base_config::<AutopilotAppConfig>(
            &BaseSpec::AUTOPILOT,
            "127.0.0.1:8082",
            30,
            |s| Ok(AutopilotAppConfig::parse_str(s)?),
            |cfg, get| cfg.apply_env_with(get),
        )
    }

    #[test]
    fn config_requires_cluster_bootstrap_and_rejects_direct_or_legacy_fields() {
        // Unconfigured default fails closed (no unauthenticated/disconnected mode).
        assert!(matches!(
            AutopilotAppConfig::default().validate(),
            Err(Error::InvalidArgument(_))
        ));

        // Direct agent mode fails closed (controller + mTLS cluster mode required).
        let direct = AutopilotAppConfig::default().with_bootstrap(BootstrapSettings {
            agent_addr: Some("127.0.0.1:7000".into()),
            tls_dir: Some(PathBuf::from("/run/gamja/pki")),
            ..Default::default()
        });
        assert!(matches!(direct.validate(), Err(Error::InvalidArgument(_))));

        // Cluster bootstrap validates cleanly on both loopback and 0.0.0.0 with zero static tokens.
        for addr in ["127.0.0.1:8082", "0.0.0.0:8082", "[::]:8082"] {
            let mut cfg = AutopilotAppConfig::default().with_bootstrap(BootstrapSettings {
                controller_seeds: vec!["https://gamja-controller:7443".into()],
                pki_dir: Some(PathBuf::from("/run/gamja/pki")),
                node_id: Some("gamja-autopilot-1".into()),
                ..Default::default()
            });
            cfg.base.bind = addr.parse().unwrap();
            assert!(
                cfg.validate().is_ok(),
                "{addr} must validate in cluster mode"
            );
        }

        // Legacy static bearer token keys fail closed via deny_unknown_fields.
        let legacy_toml = r#"
bind = "0.0.0.0:8082"
[ingest_token]
secret = "old"
principal = "old"
"#;
        assert!(AutopilotAppConfig::parse_str(legacy_toml).is_err());
    }
}
