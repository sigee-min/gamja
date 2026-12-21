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
        gateway_kit::bind_env!(self, &env;
            // Preserve node_id override when controller seeds came from TOML instead of GAMJA_CONTROLLER.
            |c, e| {
                if let Some(boot) = &mut c.base.bootstrap
                    && let Some(node_id) = e.get_any(&[env::NODE_ID, "HOSTNAME"])
                {
                    boot.node_id = Some(node_id);
                }
            },
            parse "GAMJA_AUTOPILOT_EVENT_POLL_INTERVAL_MS" => event_poll_interval_ms,
            parse "GAMJA_AUTOPILOT_LEASE_TTL_MS" => replica_lease_ttl_ms,
            |c, e| {
                let mut provider_changed = false;
                if let Some(raw) = e.get("GAMJA_AI_PROVIDER") {
                    let parsed = match raw.to_ascii_lowercase().as_str() {
                        "openrouter" => LlmProvider::OpenRouter,
                        "openai_compat" | "openai-compat" | "openai" | "ollama" | "vllm" => {
                            LlmProvider::OpenAiCompat
                        }
                        _ => return Err(Error::InvalidArgument("unsupported GAMJA_AI_PROVIDER".into())),
                    };
                    provider_changed = c.ai.provider != parsed;
                    c.ai.provider = parsed;
                }
                if let Some(url) = e.get("GAMJA_AI_BASE_URL") {
                    c.ai.base_url = url;
                } else if provider_changed {
                    c.ai.base_url = match c.ai.provider {
                        LlmProvider::OpenAiCompat => DEFAULT_OPENAI_COMPAT_BASE_URL.to_owned(),
                        LlmProvider::OpenRouter => DEFAULT_OPENROUTER_BASE_URL.to_owned(),
                    };
                }
                for (key, target, default) in [
                    ("GAMJA_AI_FAST_MODEL", &mut c.ai.fast_model, DEFAULT_FAST_MODEL),
                    ("GAMJA_AI_DEEP_MODEL", &mut c.ai.deep_model, DEFAULT_DEEP_MODEL),
                ] {
                    if let Some(v) = e.get(key) {
                        *target = v;
                    } else if target.trim().is_empty() {
                        *target = default.to_owned();
                    }
                }
                if let Some(key) = e.get("GAMJA_AI_API_KEY") {
                    c.ai.api_key = Some(SecretString::new(key));
                }
                if let Some(local) = e.get("GAMJA_AI_ALLOW_KEYLESS_LOCAL") {
                    c.ai.allow_keyless_local = parse_bool_env(&local).map_err(|_| {
                        Error::InvalidArgument("invalid GAMJA_AI_ALLOW_KEYLESS_LOCAL".into())
                    })?;
                } else if c.ai.provider == LlmProvider::OpenAiCompat
                    && c.ai.api_key.is_none()
                    && is_explicit_local_url(&c.ai.base_url)
                {
                    c.ai.allow_keyless_local = true;
                }
            },
            parse "GAMJA_AI_MAX_STEPS" => ai.max_steps,
            parse "GAMJA_AI_COALESCE_WINDOW_SECS" => ai.coalesce_window_secs,
            parse "GAMJA_AI_REQUEST_TIMEOUT_SECS" => ai.request_timeout_secs,
            |c, e| {
                c.ai.apply_decision_ai_env(e.getter()).map_err(|_| {
                    Error::InvalidArgument("invalid GAMJA_DECISION_AI_* configuration".into())
                })?;
            },
        );
        Ok(())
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
