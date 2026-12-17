//! Configuration for `gamja-gw-nfs` (TOML + environment overrides + explicit CIDR allowlist).

use gateway_kit::{
    BaseConfig, BaseConfigWire, BaseSpec, EnvReader, GatewayConfigSpec, default_connections,
    loopback_addr,
};
use ipnet::IpNet;
use model::{Error, Result, env as gamja_env};
use serde::{Deserialize, Serialize};
use std::{net::IpAddr, path::Path};

/// Parsed allowed peer lists: exact IP addresses and `(network, prefix_len)` CIDRs.
pub type AllowedPeers = (Vec<IpAddr>, Vec<(IpAddr, u8)>);

const DEFAULT_PORT: u16 = 2049;

/// Unified authorization settings (`[authz]` TOML / `GAMJA_AUTHZ_*` + `GAMJA_SECURITY_MAX_STALENESS_SECS`).
pub type AuthzSettings = gateway_kit::AuthzSettings;

/// Optional TOML bootstrap settings (`GAMJA_CONTROLLER` / `GAMJA_AGENT` env takes precedence).
pub type BootstrapSettings = transport::BootstrapSettings;

/// Top-level configuration for `gamja-gw-nfs`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default)]
pub struct NfsGatewayConfig {
    /// Dataset ID used for NFS export ID derivation and persistent `_gamja.nfs.leases` scoping.
    pub state_dataset: u64,
    /// Optional root export dataset served at `/` alongside catalog shares.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub root_dataset: Option<u64>,
    /// Optional gateway principal identity enforced against Ransomware Shield quarantine.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub principal: Option<String>,
    /// Explicit peer IP or CIDR allowlist (e.g. `["127.0.0.1/32", "10.0.0.0/8"]`).
    pub allowed_peers: Vec<String>,
    pub root_squash: bool,
    pub read_only: bool,
    pub cross_inode_write_groups: bool,
    pub max_connections: usize,
    pub max_clients: usize,
    pub max_states: usize,
    pub max_io_bytes: u32,
    pub max_replay_bytes: usize,
    pub lease_seconds: u64,
    pub authz: AuthzSettings,
    #[serde(
        flatten,
        deserialize_with = "BaseConfigWire::deserialize_without_planes::<DEFAULT_PORT, _>"
    )]
    pub base: BaseConfig,
}

impl Default for NfsGatewayConfig {
    fn default() -> Self {
        Self {
            base: BaseConfig::with_bind(loopback_addr(DEFAULT_PORT)),
            state_dataset: 1,
            root_dataset: None,
            principal: None,
            allowed_peers: vec!["127.0.0.1/32".to_owned(), "::1/128".to_owned()],
            root_squash: true,
            read_only: false,
            cross_inode_write_groups: false,
            max_connections: default_connections(),
            max_clients: 128,
            max_states: 1024,
            max_io_bytes: 64 * 1024,
            max_replay_bytes: 4 * 1024 * 1024,
            lease_seconds: 90,
            authz: AuthzSettings::default(),
        }
    }
}

impl NfsGatewayConfig {
    pub fn parse_allowed_peers(&self) -> Result<AllowedPeers> {
        if self.allowed_peers.is_empty() || self.allowed_peers.len() > 256 {
            return Err(Error::InvalidArgument(
                "gamja-gw-nfs requires 1..=256 allowed_peers entries".into(),
            ));
        }
        let mut exact = Vec::new();
        let mut cidrs = Vec::new();
        for entry in &self.allowed_peers {
            if let Ok(ip) = entry.parse::<IpAddr>() {
                exact.push(ip);
            } else if let Ok(net) = entry.parse::<IpNet>() {
                cidrs.push((net.network(), net.prefix_len()));
            } else {
                return Err(Error::InvalidArgument(
                    "allowed_peers entries must be valid IP addresses or CIDRs".into(),
                ));
            }
        }
        Ok((exact, cidrs))
    }

    pub fn validate(&self) -> Result<()> {
        self.parse_allowed_peers()?;
        if let Some(principal) = &self.principal {
            contracts::security_shield::validate_non_empty_text(
                principal,
                contracts::security_shield::MAX_SHIELD_ID_BYTES,
                "invalid gamja-gw-nfs principal",
            )?;
        }
        if self.state_dataset == model::DatasetId::SYSTEM.0
            || self
                .root_dataset
                .is_some_and(|d| d == model::DatasetId::SYSTEM.0)
            || self.max_connections == 0
            || self.max_connections > 128
            || self.max_clients == 0
            || self.max_clients > 4096
            || self.max_states == 0
            || self.max_states > 16384
            || self.max_io_bytes == 0
            || self.max_io_bytes > 1024 * 1024
            || self.max_replay_bytes > 16 * 1024 * 1024
            || self.lease_seconds == 0
            || self.lease_seconds > 3600
            || self.authz.security_max_staleness_secs == 0
            || self.authz.security_max_staleness_secs > 86_400
        {
            return Err(Error::InvalidArgument(
                BaseSpec::NFS.invalid_limits_err.into(),
            ));
        }
        self.base.validate(&BaseSpec::NFS)
    }
}

impl GatewayConfigSpec for NfsGatewayConfig {
    const SPEC: BaseSpec = BaseSpec::NFS;
    const HAS_PLANES: bool = false;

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
        if let Some(ds) = env.parse::<u64>(gamja_env::NFS_DATASET, "invalid GAMJA_NFS_DATASET")? {
            self.state_dataset = ds;
            self.root_dataset = Some(ds);
        }
        env.set_parsed(
            "GAMJA_NFS_STATE_DATASET",
            &mut self.state_dataset,
            "invalid GAMJA_NFS_STATE_DATASET",
        )?;
        env.set_csv("GAMJA_NFS_ALLOWED_PEERS", &mut self.allowed_peers);
        env.set_bool("GAMJA_NFS_ROOT_SQUASH", &mut self.root_squash)?;
        env.set_bool("GAMJA_NFS_READ_ONLY", &mut self.read_only)?;
        env.set_opt_str("GAMJA_NFS_PRINCIPAL", &mut self.principal);
        env.set_parsed(
            "GAMJA_NFS_LEASE_SECS",
            &mut self.lease_seconds,
            "invalid GAMJA_NFS_LEASE_SECS",
        )?;
        self.authz.apply_env(env)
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
        gateway_kit::config::test_support::assert_base_config::<NfsGatewayConfig>(
            &BaseSpec::NFS,
            "127.0.0.1:2049",
            30,
            |s| Ok(toml::from_str(s)?),
            |cfg, get| cfg.apply_env_with(get),
        )
    }
}
