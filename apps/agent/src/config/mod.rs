//! `gamja-agent` configuration: TOML + typed environment overrides (zero implicit formatting).

mod domains;
mod env;
mod helpers;
mod replication;
mod settings;
mod zero_knob;

pub use domains::{
    AgentDatasetConfig, AgentIdentityConfig, AgentNetworkConfig, AgentSecurityConfig,
    LifecycleSettings, StoragePlacementSettings, StorageZeroKnobOverrides,
};
pub use helpers::{derive_replica_id, encode_hex, parse_hex16};
pub use replication::{ReplicationConfig, ReplicationPeer, ReplicationRole};
pub use settings::{
    BlockConfig, ClusterConfig, EcSettings, GcSettings, MemoryLimits, MicroStoreDiskSettings,
    NfsRootConfig, StaticTlsPem, StorageSettings,
};
pub use zero_knob::{
    ZeroKnobRuntimeTuning, resolve_zero_knob_limits, resolve_zero_knob_limits_from,
};

use contracts::validation::MAX_CONFIG_BYTES;
use gateway_kit::{default_drain_secs, default_metrics_bind, default_workers, loopback_addr};
use helpers::{read_pem_file, resolve};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{net::SocketAddr, path::Path, time::Duration};
use transport::{BootstrapConfig, BootstrapMode};
use zeroize::Zeroizing;

pub(super) fn default_node_id() -> String {
    "gamja-agent".to_owned()
}
pub(super) const fn default_rpc_bind() -> SocketAddr {
    loopback_addr(7000)
}
pub(super) const fn default_heartbeat_ms() -> u64 {
    5_000
}

const fn default_cdc_retention_ms() -> u64 {
    table::engine::cdc_gate::CDC_STREAM_RETENTION_MS
}

/// Top-level `gamja-agent` configuration.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentConfig {
    #[serde(flatten)]
    pub identity: AgentIdentityConfig,
    #[serde(flatten)]
    pub network: AgentNetworkConfig,
    #[serde(flatten)]
    pub security: AgentSecurityConfig,
    #[serde(flatten)]
    pub datasets: AgentDatasetConfig,
    #[serde(default)]
    pub limits: MemoryLimits,
    #[serde(default)]
    pub storage: StorageSettings,
    #[serde(default)]
    pub gc: GcSettings,
    #[serde(default)]
    pub ec: EcSettings,
    #[serde(default)]
    pub lifecycle: LifecycleSettings,
    /// Time-based CDC retention, defaulting to 24 hours.
    #[serde(default = "default_cdc_retention_ms")]
    pub cdc_retention_ms: u64,
    /// Optional Cluster Mode (`GAMJA_CONTROLLER` + `GAMJA_JOIN_TOKEN`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster: Option<ClusterConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nfs_root: Option<NfsRootConfig>,
    #[serde(default)]
    pub block: Option<BlockConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replication: Option<ReplicationConfig>,
}

impl AgentConfig {
    /// Load TOML config from `path`, resolve relative paths, apply env overrides, and validate.
    pub fn read(path: &Path) -> Result<Self> {
        let text = model::fs::read_text(path, MAX_CONFIG_BYTES)?;
        let mut cfg: Self = toml::from_str(&text)
            .map_err(|e| Error::invalid_input("invalid gamja-agent TOML configuration", e))?;
        let base = path.parent().unwrap_or_else(|| Path::new("."));
        cfg.resolve_paths(base);
        cfg.apply_env_with(|k| std::env::var(k).ok())?;
        cfg.validate()?;
        Ok(cfg)
    }

    fn resolve_paths(&mut self, base: &Path) {
        for dev in &mut self.datasets.devices {
            *dev = resolve(base, dev);
        }
        if let Some(dir) = &mut self.datasets.metadata_directory {
            *dir = resolve(base, dir);
        }
        for candidate in &mut self.datasets.join_candidates {
            *candidate = resolve(base, candidate);
        }
        if let Some(dir) = &mut self.security.tls_dir {
            *dir = resolve(base, dir);
        }
        if let Some(cluster) = &mut self.cluster {
            cluster.pki_dir = resolve(base, &cluster.pki_dir);
        }
        if let Some(repl) = &mut self.replication {
            repl.resolve_paths(base);
        }
    }

    pub fn has_tls(&self) -> bool {
        self.cluster.is_some() || self.security.tls_dir.is_some()
    }

    pub fn expected_group(&self) -> Result<Option<[u8; 16]>> {
        self.identity.expected_group()
    }

    pub fn read_static_tls(&self) -> Result<Option<StaticTlsPem>> {
        let Some(dir) = &self.security.tls_dir else {
            return Ok(None);
        };
        Ok(Some(StaticTlsPem {
            ca: read_pem_file(&dir.join("ca.crt"))?,
            cert: read_pem_file(&dir.join("tls.crt"))?,
            key: read_pem_file(&dir.join("tls.key"))?,
        }))
    }

    pub fn build_bootstrap_config(&self) -> Result<Option<BootstrapConfig>> {
        let Some(cluster) = &self.cluster else {
            return Ok(None);
        };
        let mut ip_addrs = cluster.ip_addrs.clone();
        if !self.network.rpc_bind.ip().is_unspecified() {
            let ip_str = self.network.rpc_bind.ip().to_string();
            if !ip_addrs.contains(&ip_str) {
                ip_addrs.push(ip_str);
            }
        }
        if ip_addrs.is_empty() {
            ip_addrs.push("127.0.0.1".to_owned());
        }
        Ok(Some(BootstrapConfig {
            mode: BootstrapMode::Cluster {
                controller_seeds: cluster.controller_seeds.clone(),
                join_token: cluster
                    .join_token
                    .as_ref()
                    .map(|t| Zeroizing::new(t.expose_secret().to_owned())),
                pki_dir: cluster.pki_dir.clone(),
                node_id: self.identity.node_id.clone(),
                dns_names: cluster.dns_names.clone(),
                ip_addrs,
                renew_before_secs: cluster.renew_before_secs,
                discover_wait_ms: 5_000,
                background_poll_interval: Duration::from_secs(5),
            },
        }))
    }

    pub fn validate(&self) -> Result<()> {
        if self.cdc_retention_ms == 0 {
            return Err(Error::InvalidArgument(
                "cdc_retention_ms must be positive".into(),
            ));
        }
        self.identity.validate()?;
        self.limits.build()?;
        self.gc.validate()?;
        self.ec.validate()?;
        self.lifecycle.validate()?;
        self.storage.validate()?;
        if self.storage.journal_wait_ms > 2000 {
            return Err(Error::InvalidArgument(
                "invalid gamja-agent worker, drain, heartbeat, or storage settings".into(),
            ));
        }
        self.datasets.validate()?;
        self.network.validate()?;
        if let Some(url) = self.network.id_vault_url.as_deref() {
            gateway_kit::http::IdVaultStsClient::validate_endpoint(url)?;
        }
        self.security
            .validate(self.network.rpc_bind, self.cluster.is_some())?;
        if let Some(cluster) = &self.cluster {
            cluster.validate()?;
        }
        if let Some(nfs) = &self.nfs_root {
            nfs.validate()?;
        }
        if let Some(block) = &self.block {
            block.validate()?;
        }
        if let Some(repl) = &self.replication {
            repl.validate(
                &self.identity.node_id,
                &self.identity.rack,
                self.has_tls(),
                &self.datasets.devices,
            )?;
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;
    use contracts::secret::REDACTED;
    use std::path::PathBuf;

    #[test]
    fn flat_agent_config_contract() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let mut cfg: AgentConfig = toml::from_str("devices=[]")?;
        assert_eq!(cfg.network.rpc_bind, loopback_addr(7000));
        assert_eq!(cfg.network.drain_timeout_seconds, 30);
        cfg.apply_env_with(|k| match k {
            "GAMJA_AGENT_BIND" => Some("127.0.0.1:7100".into()),
            "GAMJA_DRAIN_TIMEOUT_SECS" => Some("65".into()),
            _ => None,
        })?;
        let flat = serde_json::to_value(&cfg)?;
        assert_eq!(flat["rpc_bind"], "127.0.0.1:7100");
        assert_eq!(flat["drain_timeout_seconds"], 65);
        assert!(flat.get("network").is_none());
        assert_eq!(
            serde_json::to_value(serde_json::from_value::<AgentConfig>(flat.clone())?)?,
            flat
        );
        for bad in [
            "devices=[]\nrpc_bnd='x'",
            "devices=[]\nstream_buffer_count=2",
            "devices=[]\ndevices=[]",
        ] {
            assert!(toml::from_str::<AgentConfig>(bad).is_err());
        }
        assert!(
            serde_json::from_str::<AgentConfig>(r#"{"devices":[],"node_id":"a","node_id":"b"}"#)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn id_vault_endpoint_is_optional_and_uses_gateway_origin_shape() {
        let mut cfg: AgentConfig = toml::from_str("devices = [\"/tmp/dev0.img\"]\n").unwrap();
        assert!(cfg.network.id_vault_url.is_none());
        cfg.apply_env_with(|key| {
            (key == model::env::ID_VAULT_URL).then(|| "https://gamja-id:8084".to_owned())
        })
        .unwrap();
        assert_eq!(
            cfg.network.id_vault_url.as_deref(),
            Some("https://gamja-id:8084")
        );
        let cfg: AgentConfig = toml::from_str(
            "devices = [\"/tmp/dev0.img\"]\nid_vault_url = \"https://gamja-id:8084\"\n",
        )
        .unwrap();
        assert_eq!(
            cfg.network.id_vault_url.as_deref(),
            Some("https://gamja-id:8084")
        );
    }

    #[test]
    fn agent_config_debug_redacts_cluster_join_token() {
        let mut cfg: AgentConfig = toml::from_str("devices = [\"/tmp/dev0.img\"]\n").unwrap();
        cfg.cluster = Some(ClusterConfig {
            controller_seeds: vec!["https://127.0.0.1:7443".into()],
            join_token: Some("gjt1.agent.join.secret.8888".into()),
            pki_dir: PathBuf::from("/var/lib/gamja/pki"),
            dns_names: Vec::new(),
            ip_addrs: Vec::new(),
            renew_before_secs: 3600,
        });
        let dbg = format!("{cfg:?}");
        assert!(dbg.contains(REDACTED));
        assert!(!dbg.contains("gjt1.agent.join.secret.8888"));
    }

    #[test]
    fn agent_config_read_preserves_toml_parse_context() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("agent.toml");
        std::fs::write(
            &cfg_path,
            "devices = [\"/tmp/a.img\"]\nunknown_field = 42\n",
        )
        .unwrap();
        let err = AgentConfig::read(&cfg_path).unwrap_err();
        assert!(matches!(err, Error::InvalidArgument(_)));
        let msg = err.to_string();
        assert!(
            msg.contains("invalid gamja-agent TOML configuration"),
            "{msg}"
        );
        assert!(msg.contains("unknown_field"), "{msg}");
    }

    #[test]
    fn agent_config_cdc_retention_defaults_and_positive_override() {
        let default: AgentConfig = toml::from_str("devices = [\"/tmp/dev0.img\"]\n").unwrap();
        assert_eq!(default.cdc_retention_ms, default_cdc_retention_ms());
        let cfg: AgentConfig =
            toml::from_str("devices = [\"/tmp/dev0.img\"]\ncdc_retention_ms = 1000\n").unwrap();
        assert_eq!(cfg.cdc_retention_ms, 1000);
        let invalid: AgentConfig =
            toml::from_str("devices = [\"/tmp/dev0.img\"]\ncdc_retention_ms = 0\n").unwrap();
        assert!(
            invalid
                .validate()
                .unwrap_err()
                .to_string()
                .contains("cdc_retention_ms must be positive")
        );
    }

    #[test]
    fn agent_config_applies_cert_sans_to_file_cluster_and_k8s_env_bootstrap() {
        // Helm agent.toml defines [cluster] without GAMJA_CONTROLLER in env; GAMJA_CERT_IPS must
        // still override cluster.ip_addrs so the enrolled leaf cert carries the Pod IP SAN.
        let mut cfg: AgentConfig = toml::from_str(
            r#"
devices = ["/var/lib/gamja/data/pool.img"]
rpc_bind = "0.0.0.0:7000"
[cluster]
controller_seeds = ["https://gamja-controller.gamja-control.svc.cluster.local:7443"]
pki_dir = "/run/gamja/pki"
dns_names = ["gamja-agent", "gamja-agent-headless"]
"#,
        )
        .unwrap();
        cfg.apply_env_with(|k| match k {
            "GAMJA_NODE_ID" => Some("gamja-agent-0".into()),
            "GAMJA_CERT_IPS" => Some("10.244.0.31".into()),
            "GAMJA_AGENT_ADVERTISE" => Some("10.244.0.31:7000".into()),
            _ => None,
        })
        .unwrap();
        cfg.validate().unwrap();
        let boot = cfg.build_bootstrap_config().unwrap().unwrap();
        match boot.mode {
            BootstrapMode::Cluster {
                node_id,
                dns_names,
                ip_addrs,
                ..
            } => {
                assert_eq!(node_id, "gamja-agent-0");
                assert_eq!(dns_names, vec!["gamja-agent", "gamja-agent-headless"]);
                assert_eq!(ip_addrs, vec!["10.244.0.31"]);
            }
            other => panic!("expected Cluster bootstrap mode, got {other:?}"),
        }

        // Env-only K8s SA enrollment (BootstrapMode::ClusterK8s) also populates cluster config.
        let pin = "88fc1a9baab06e408ed3d7316dad579f12ca661ba9a49392ba69980c8f6a6765";
        let env_cfg = AgentConfig::from_env_with(|k| match k {
            "GAMJA_DEVICES" => Some("/var/lib/gamja/data/pool.img".into()),
            "GAMJA_NODE_ID" => Some("gamja-agent-0".into()),
            "GAMJA_CONTROLLER" => {
                Some("https://gamja-controller.gamja-control.svc.cluster.local:7443".into())
            }
            "GAMJA_K8S_SA_TOKEN_FILE" => {
                Some("/var/run/secrets/gamja.io/serviceaccount/token".into())
            }
            "GAMJA_CA_SHA256_PIN" => Some(pin.into()),
            "GAMJA_CERT_DNS" => Some("gamja-agent,gamja-agent-headless".into()),
            "GAMJA_CERT_IPS" => Some("10.244.0.31".into()),
            _ => None,
        })
        .unwrap();
        let cluster = env_cfg.cluster.as_ref().expect("cluster config populated");
        assert_eq!(
            cluster.dns_names,
            vec!["gamja-agent", "gamja-agent-headless"]
        );
        assert_eq!(cluster.ip_addrs, vec!["10.244.0.31"]);
    }
}
