//! Configuration for stateless `gamja-gw-kvstore` (`:6379` TCP/TLS RESP2/RESP3 + `:9090` probes).
//!
//! Set `public_endpoint_host` and `public_endpoint_port` (or the corresponding
//! `GAMJA_KVSTORE_PUBLIC_ENDPOINT_HOST` / `GAMJA_KVSTORE_PUBLIC_ENDPOINT_PORT` env
//! variables) explicitly on every gateway. In a local deployment with Edge
//! listening on loopback, use `public_endpoint_host = "127.0.0.1"` and
//! `public_endpoint_port = 6379`; production nodes use the shared public Edge
//! DNS/IP and port, not their own listener or pod addresses.

use crate::resp_server::{
    DEFAULT_MAX_PIPELINE_BYTES, DEFAULT_MAX_PIPELINE_COMMANDS, DEFAULT_PREAUTH_MEMORY_BUDGET_BYTES,
};
use gateway_kit::{
    BaseConfig, BaseConfigWire, BaseSpec, EnvReader, PlaneIsolationLimits, RoleClaimAuthzSettings,
    RuntimeLimits, load_env, loopback_addr, read_config, resolve_relative_path,
};
use model::{Error, Result, env as gamja_env};
use serde::{Deserialize, Serialize};
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
};
use transport::BootstrapConfig;

/// Optional TOML bootstrap block (`GAMJA_CONTROLLER` / `GAMJA_AGENT` overrides).
pub type BootstrapSettings = transport::BootstrapSettings;
/// Minimal identity authority settings for SigV4/STS/OIDC/IAM verification.
pub type AuthSettings = auth::OriginAuthFileSettings;
/// Declarative authz bootstrap, staleness, and OIDC role-claim settings.
pub type AuthzSettings = RoleClaimAuthzSettings;

const DEFAULT_API_PORT: u16 = 8088;
const DEFAULT_MAX_CONNECTIONS: usize = 256;
const HARD_MAX_CONNECTIONS: usize = 512;
const DEFAULT_BLOCKING_WORKERS: usize = 32;
const MAX_PREAUTH_BUDGET_BYTES: usize = 16 * 1024 * 1024;
const MAX_PIPELINE_BYTES_CEILING: usize = 4 * 1024 * 1024;
const DEFAULT_HANDSHAKE_TIMEOUT_SECS: u64 = 10;
const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 300;
const DEFAULT_CLOCK_SKEW_SECS: u64 = 300;
const DEFAULT_PUBSUB_POLL_INTERVAL_MS: u64 =
    kvstore::pubsub::DEFAULT_POLL_INTERVAL.as_millis() as u64;
const MIN_PUBSUB_POLL_INTERVAL_MS: u64 = kvstore::pubsub::MIN_POLL_INTERVAL.as_millis() as u64;
const MAX_PUBSUB_POLL_INTERVAL_MS: u64 = kvstore::pubsub::MAX_POLL_INTERVAL.as_millis() as u64;

/// Transport security mode for the `:6379` RESP listener.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum KvTlsMode {
    /// Explicit loopback-only plaintext for in-process/local tests; never a TLS fallback.
    Direct,
    /// Server-side `rustls` TLS (`tokio_rustls::TlsAcceptor`) using explicit PEM cert & key files.
    ServerTls,
    /// Cluster mTLS behind `gamja-edge`, using the enrolled, rotating gateway identity.
    #[default]
    EdgeMtls,
}

impl std::str::FromStr for KvTlsMode {
    type Err = &'static str;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s {
            "direct" => Ok(Self::Direct),
            "server_tls" => Ok(Self::ServerTls),
            "edge_mtls" => Ok(Self::EdgeMtls),
            _ => Err("expected \"direct\", \"server_tls\", or \"edge_mtls\""),
        }
    }
}

/// `:6379` RESP listener TLS settings.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct KvTlsSettings {
    #[serde(default)]
    pub mode: KvTlsMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_path: Option<PathBuf>,
}

impl KvTlsSettings {
    fn resolve_paths(&mut self, base_dir: &Path) {
        if let Some(ref mut cert) = self.cert_path {
            resolve_relative_path(base_dir, cert);
        }
        if let Some(ref mut key) = self.key_path {
            resolve_relative_path(base_dir, key);
        }
    }
}

/// Top-level configuration for stateless `gamja-gw-kvstore`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default)]
pub struct KvGatewayConfig {
    /// `:8088` HTTP/2 + mTLS control-plane listener address (native JSON + AWS ElastiCache).
    pub api_bind: SocketAddr,
    /// Required client-facing shared Edge RESP endpoint (never the gateway bind).
    pub public_endpoint_host: String,
    pub public_endpoint_port: u16,
    pub region: String,
    pub cluster: String,
    /// Case-sensitive Pub/Sub origin (GAMJA_NODE_ID), unique per live publisher.
    /// Use 1–64 ASCII letters, digits, dots, underscores or hyphens. Omit to
    /// generate. Stop legacy aliases and drain their full TTL before reuse.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pod_id: Option<String>,
    pub tls: KvTlsSettings,
    pub auth: AuthSettings,
    pub authz: AuthzSettings,
    pub max_connections: usize,
    pub max_blocking_workers: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub io_worker_threads: Option<usize>,
    pub preauth_memory_budget_bytes: usize,
    pub max_pipeline_commands: usize,
    pub max_pipeline_bytes: usize,
    pub handshake_timeout_seconds: u64,
    pub idle_timeout_seconds: u64,
    pub pubsub_poll_interval_ms: u64,
    pub max_clock_skew_seconds: u64,
    #[serde(
        flatten,
        deserialize_with = "BaseConfigWire::deserialize_strict::<{ kvstore::DEFAULT_KVSTORE_PORT }, _>"
    )]
    pub base: BaseConfig,
}

impl Default for KvGatewayConfig {
    fn default() -> Self {
        let runtime = RuntimeLimits::with_blocking_workers(DEFAULT_BLOCKING_WORKERS);
        Self {
            base: BaseConfig::with_bind(loopback_addr(kvstore::DEFAULT_KVSTORE_PORT)),
            api_bind: loopback_addr(DEFAULT_API_PORT),
            public_endpoint_host: String::new(),
            public_endpoint_port: 0,
            region: "us-east-1".to_owned(),
            cluster: "default".to_owned(),
            pod_id: None,
            tls: KvTlsSettings::default(),
            auth: AuthSettings::default(),
            authz: AuthzSettings::default(),
            max_connections: DEFAULT_MAX_CONNECTIONS,
            max_blocking_workers: runtime.max_blocking_workers,
            io_worker_threads: runtime.io_worker_threads,
            preauth_memory_budget_bytes: DEFAULT_PREAUTH_MEMORY_BUDGET_BYTES,
            max_pipeline_commands: DEFAULT_MAX_PIPELINE_COMMANDS,
            max_pipeline_bytes: DEFAULT_MAX_PIPELINE_BYTES,
            handshake_timeout_seconds: DEFAULT_HANDSHAKE_TIMEOUT_SECS,
            idle_timeout_seconds: DEFAULT_IDLE_TIMEOUT_SECS,
            pubsub_poll_interval_ms: DEFAULT_PUBSUB_POLL_INTERVAL_MS,
            max_clock_skew_seconds: DEFAULT_CLOCK_SKEW_SECS,
        }
    }
}

impl KvGatewayConfig {
    pub const fn runtime_limits(&self) -> RuntimeLimits {
        RuntimeLimits::new(self.max_blocking_workers, self.io_worker_threads)
    }

    pub fn read(path: &Path) -> Result<Self> {
        read_config(
            path,
            &BaseSpec::KVSTORE,
            |text| {
                toml::from_str(text)
                    .map_err(|_| Error::InvalidArgument(BaseSpec::KVSTORE.invalid_toml_err.into()))
            },
            |base, cfg| {
                cfg.authz.resolve_paths(base);
                cfg.tls.resolve_paths(base);
            },
            |cfg| cfg.apply_env_with(Self::process_env()?),
            Self::validate,
        )
    }

    pub fn from_env() -> Result<Self> {
        Self::from_env_with(Self::process_env()?)
    }

    fn process_env() -> Result<impl Fn(&str) -> Option<String>> {
        // A non-Unicode NODE_ID is explicit and must never trigger generation.
        let node_id = std::env::var_os(gamja_env::NODE_ID)
            .map(|raw| raw.into_string())
            .transpose()
            .map_err(|_| Error::InvalidArgument("invalid Pub/Sub pod_id: expected ASCII".into()))?;
        Ok(move |key: &str| match key {
            gamja_env::NODE_ID => node_id.clone(),
            _ => std::env::var(key).ok(),
        })
    }

    pub fn from_env_with(get: impl Fn(&str) -> Option<String>) -> Result<Self> {
        load_env(get, Self::apply_env_with, Self::validate)
    }

    fn apply_env_with(&mut self, get: impl Fn(&str) -> Option<String>) -> Result<()> {
        let env = EnvReader::new(get);
        self.base.apply_env(&env, &BaseSpec::KVSTORE)?;
        env.set_parsed(
            gamja_env::KVSTORE_ADDR,
            &mut self.base.bind,
            "invalid GAMJA_KVSTORE_ADDR",
        )?;
        env.set_parsed(
            gamja_env::KVSTORE_API_BIND,
            &mut self.api_bind,
            "invalid GAMJA_KVSTORE_API_BIND",
        )?;
        env.set_str(
            "GAMJA_KVSTORE_PUBLIC_ENDPOINT_HOST",
            &mut self.public_endpoint_host,
        );
        env.set_parsed(
            "GAMJA_KVSTORE_PUBLIC_ENDPOINT_PORT",
            &mut self.public_endpoint_port,
            "invalid GAMJA_KVSTORE_PUBLIC_ENDPOINT_PORT",
        )?;
        env.set_str(gamja_env::KVSTORE_REGION, &mut self.region);
        env.set_str(gamja_env::KVSTORE_CLUSTER, &mut self.cluster);
        // Preserve explicit empty and untrimmed IDs for lossless validation.
        if let Some(raw) = env.getter()(gamja_env::NODE_ID) {
            self.pod_id = Some(raw);
        }
        env.set_parsed(
            "GAMJA_KVSTORE_TLS_MODE",
            &mut self.tls.mode,
            "invalid GAMJA_KVSTORE_TLS_MODE (expected \"direct\", \"server_tls\", or \"edge_mtls\")",
        )?;
        env.set_opt_path("GAMJA_KVSTORE_TLS_CERT", &mut self.tls.cert_path);
        env.set_opt_path("GAMJA_KVSTORE_TLS_KEY", &mut self.tls.key_path);
        self.authz.apply_env(&env, "GAMJA_KVSTORE_ROLE_CLAIM")?;
        env.apply_edge_origin_env(
            &[gamja_env::PUBLIC_ORIGIN],
            &mut self.auth.public_origin,
            &mut self.auth.allow_insecure_loopback,
            &self.auth.trusted_proxy_ips,
            &self.auth.trusted_proxy_cidrs,
        )?;
        env.set_parsed(
            "GAMJA_KVSTORE_MAX_CONNECTIONS",
            &mut self.max_connections,
            "invalid GAMJA_KVSTORE_MAX_CONNECTIONS",
        )?;
        env.set_parsed(
            "GAMJA_KVSTORE_MAX_BLOCKING_WORKERS",
            &mut self.max_blocking_workers,
            "invalid GAMJA_KVSTORE_MAX_BLOCKING_WORKERS",
        )?;
        Ok(())
    }

    pub fn build_bootstrap_config(&self) -> Result<BootstrapConfig> {
        self.base
            .build_bootstrap_config(BaseSpec::KVSTORE.service_name)
    }

    pub fn public_endpoint(&self) -> Result<kvstore::ClusterEndpoint> {
        kvstore::ClusterEndpoint::new(&self.public_endpoint_host, self.public_endpoint_port)
    }

    /// Effective [`PlaneIsolationLimits`], resolving omitted fields against `max_connections`.
    pub fn effective_plane_isolation(&self) -> PlaneIsolationLimits {
        self.base.effective_plane_isolation(self.max_connections)
    }

    pub fn validate(&self) -> Result<()> {
        self.validate_with_origin().map(|_| ())
    }

    pub(crate) fn validate_with_origin(&self) -> Result<Option<kvstore::pubsub::PubSubOrigin>> {
        let origin = self.pod_id.as_deref().map(str::parse).transpose()?;
        self.public_endpoint()?;
        if self.region.is_empty() || self.region.len() > 64 {
            return Err(Error::InvalidArgument("invalid AWS region".into()));
        }
        if self.cluster.is_empty()
            || self.cluster.len() > 128
            || self.cluster.contains('/')
            || self.cluster.contains(':')
        {
            return Err(Error::InvalidArgument(
                "invalid KVStore cluster name".into(),
            ));
        }
        match self.tls.mode {
            KvTlsMode::Direct => {
                if !self.base.bind.ip().is_loopback() {
                    return Err(Error::InvalidArgument(
                        "direct kvstore mode is restricted to loopback; use server_tls or edge_mtls"
                            .into(),
                    ));
                }
            }
            KvTlsMode::ServerTls => {
                if self.tls.cert_path.is_none() || self.tls.key_path.is_none() {
                    return Err(Error::InvalidArgument(
                        "server_tls mode requires both tls.cert_path and tls.key_path".into(),
                    ));
                }
            }
            KvTlsMode::EdgeMtls => {}
        }
        self.authz.validate("invalid KVStore authz role_claim")?;
        self.auth.to_auth_config()?;
        if self.max_connections == 0
            || self.max_connections > HARD_MAX_CONNECTIONS
            || self.preauth_memory_budget_bytes < crate::resp_server::PREAUTH_MIN_CONN_CHARGE
            || self.preauth_memory_budget_bytes > MAX_PREAUTH_BUDGET_BYTES
            || self.max_pipeline_commands == 0
            || self.max_pipeline_commands > DEFAULT_MAX_PIPELINE_COMMANDS
            || !(4096..=MAX_PIPELINE_BYTES_CEILING).contains(&self.max_pipeline_bytes)
            || self.handshake_timeout_seconds == 0
            || self.idle_timeout_seconds == 0
            || !(MIN_PUBSUB_POLL_INTERVAL_MS..=MAX_PUBSUB_POLL_INTERVAL_MS)
                .contains(&self.pubsub_poll_interval_ms)
        {
            return Err(Error::InvalidArgument(
                BaseSpec::KVSTORE.invalid_limits_err.into(),
            ));
        }
        self.runtime_limits()
            .validate(128, BaseSpec::KVSTORE.invalid_limits_err)?;
        self.effective_plane_isolation()
            .validate(BaseSpec::KVSTORE.invalid_limits_err)?;
        self.base.validate(&BaseSpec::KVSTORE)?;
        Ok(origin)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flat_base_config_contract() -> std::result::Result<(), Box<dyn std::error::Error>> {
        gateway_kit::config::test_support::assert_base_config::<KvGatewayConfig>(
            &BaseSpec::KVSTORE,
            "127.0.0.1:6379",
            30,
            |s| Ok(toml::from_str(s)?),
            |cfg, get| cfg.apply_env_with(get),
        )
    }

    #[test]
    fn shared_plane_wire_round_trips_and_defaults_match_server() {
        for src in [
            "",
            "[plane_isolation.data]\nburst = 23",
            r#"
            [plane_isolation]
            concurrency_retry_after_secs = 5
            preauth = { max_concurrent = 1, rate_limit_rps = 2, burst = 3 }
            control = { max_concurrent = 4, rate_limit_rps = 5, burst = 6 }
            data = { max_concurrent = 7, rate_limit_rps = 8, burst = 9 }
        "#,
        ] {
            let cfg: KvGatewayConfig = toml::from_str(src).unwrap();
            let encoded = toml::to_string(&cfg).unwrap();
            let decoded: KvGatewayConfig = toml::from_str(&encoded).unwrap();
            assert_eq!(decoded.base.plane_isolation, cfg.base.plane_isolation);
            for config in [decoded, KvGatewayConfig::default()] {
                assert_eq!(
                    config.preauth_memory_budget_bytes,
                    DEFAULT_PREAUTH_MEMORY_BUDGET_BYTES
                );
                assert_eq!(config.max_pipeline_commands, DEFAULT_MAX_PIPELINE_COMMANDS);
                assert_eq!(config.max_pipeline_bytes, DEFAULT_MAX_PIPELINE_BYTES);
            }
        }
    }

    #[test]
    fn plane_environment_overrides_only_supplied_limits() {
        let load = |limit: &str| {
            KvGatewayConfig::from_env_with(|key| match key {
                "GAMJA_KVSTORE_PUBLIC_ENDPOINT_HOST" => Some("127.0.0.1".into()),
                "GAMJA_KVSTORE_PUBLIC_ENDPOINT_PORT" => Some("6379".into()),
                "GAMJA_DP_MAX_CONCURRENT" => Some(limit.into()),
                _ => None,
            })
        };
        assert_eq!(
            load("4")
                .unwrap()
                .effective_plane_isolation()
                .data
                .max_concurrent,
            4
        );
        assert!(load("0").is_err());
        let mut config: KvGatewayConfig = toml::from_str(
            r#"
            public_endpoint_host = "edge.example.test"
            public_endpoint_port = 6379
            [plane_isolation.control]
            max_concurrent = 3
            [plane_isolation.data]
            max_concurrent = 8
            burst = 123
        "#,
        )
        .unwrap();
        let mut expected = config.effective_plane_isolation();
        expected.data.max_concurrent = 4;
        config
            .apply_env_with(|key| (key == "GAMJA_DP_MAX_CONCURRENT").then(|| "4".into()))
            .unwrap();
        config.validate().unwrap();
        assert_eq!(config.effective_plane_isolation(), expected);
    }

    #[test]
    fn plane_isolation_defaults_partial_toml_and_fail_closed_validation() {
        let mut cfg = KvGatewayConfig {
            public_endpoint_host: "edge.example.test".into(),
            public_endpoint_port: 6379,
            max_connections: 64,
            ..Default::default()
        };
        let eff = cfg.effective_plane_isolation();
        assert_eq!(eff, PlaneIsolationLimits::default_for_max_active(64));
        assert!(cfg.validate().is_ok());

        let parsed: KvGatewayConfig = toml::from_str(
            r#"
            public_endpoint_host = "edge.example.test"
            public_endpoint_port = 6379
            max_connections = 64
            [plane_isolation.control]
            max_concurrent = 4
            "#,
        )
        .expect("partial plane_isolation TOML must deserialize");
        let expected_64 = PlaneIsolationLimits::default_for_max_active(64);
        let parsed_eff = parsed.effective_plane_isolation();
        assert_eq!(parsed_eff.control.max_concurrent, 4);
        assert_eq!(
            parsed_eff.control.rate_limit_rps,
            expected_64.control.rate_limit_rps
        );
        assert_eq!(parsed_eff.control.burst, expected_64.control.burst);
        assert_eq!(parsed_eff.preauth, expected_64.preauth);
        assert_eq!(parsed_eff.data, expected_64.data);
        assert!(parsed.validate().is_ok());

        // Environment override of max_connections must also re-resolve omitted plane budgets.
        let mut with_env = parsed.clone();
        with_env
            .apply_env_with(|k| match k {
                "GAMJA_KVSTORE_MAX_CONNECTIONS" => Some("32".into()),
                _ => None,
            })
            .expect("env override must apply");
        let expected_32 = PlaneIsolationLimits::default_for_max_active(32);
        let env_eff = with_env.effective_plane_isolation();
        assert_eq!(env_eff.control.max_concurrent, 4);
        assert_eq!(env_eff.preauth, expected_32.preauth);
        assert_eq!(env_eff.data, expected_32.data);
        assert!(with_env.validate().is_ok());

        cfg.base.plane_isolation = Some(gateway_kit::PlaneIsolationLimitsWire {
            control: Some(gateway_kit::PlaneBudgetLimitsWire {
                max_concurrent: Some(0),
                ..Default::default()
            }),
            ..Default::default()
        });
        assert!(cfg.validate().is_err());

        cfg.base.plane_isolation = Some(gateway_kit::PlaneIsolationLimitsWire {
            control: Some(gateway_kit::PlaneBudgetLimitsWire {
                max_concurrent: Some(4),
                ..Default::default()
            }),
            data: Some(gateway_kit::PlaneBudgetLimitsWire {
                rate_limit_rps: Some(100),
                burst: Some(0),
                ..Default::default()
            }),
            ..Default::default()
        });
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn explicit_gateway_origin_is_never_trimmed_or_defaulted() {
        let load = |id: &str| {
            KvGatewayConfig::from_env_with(|key| match key {
                gamja_env::NODE_ID => Some(id.into()),
                "GAMJA_KVSTORE_PUBLIC_ENDPOINT_HOST" => Some("127.0.0.1".into()),
                "GAMJA_KVSTORE_PUBLIC_ENDPOINT_PORT" => Some("6379".into()),
                _ => None,
            })
        };
        for raw in ["", " ", " west", "west ", "west/1", &"w".repeat(65)] {
            assert!(
                matches!(load(raw), Err(Error::InvalidArgument(msg)) if msg.contains("pod_id"))
            );
        }
        assert!(load("West_4.a-Z").is_ok_and(|cfg| cfg.pod_id.as_deref() == Some("West_4.a-Z")));
    }

    #[test]
    fn public_endpoint_is_required_and_validated() {
        let mut config = KvGatewayConfig::default();
        assert!(config.validate().is_err());
        assert!(KvGatewayConfig::from_env_with(|_| None).is_err());
        let local = KvGatewayConfig::from_env_with(|key| match key {
            "GAMJA_KVSTORE_PUBLIC_ENDPOINT_HOST" => Some("127.0.0.1".into()),
            "GAMJA_KVSTORE_PUBLIC_ENDPOINT_PORT" => Some("6379".into()),
            _ => None,
        });
        assert!(local.is_ok());
        config.public_endpoint_port = 6379;
        for host in [
            "",
            "0.0.0.0",
            "::",
            "::ffff:0.0.0.0",
            "255.255.255.255",
            "*",
            "http://edge",
            "edge:6379",
            "bad host",
            "999.999.999.999",
        ] {
            config.public_endpoint_host = host.into();
            assert!(config.validate().is_err(), "accepted {host}");
        }
        config.public_endpoint_host = "edge.example.test".into();
        assert!(config.validate().is_ok());
        config.public_endpoint_port = 0;
        assert!(config.validate().is_err());
    }
}
