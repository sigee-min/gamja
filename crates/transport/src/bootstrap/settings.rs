use super::{BootstrapConfig, BootstrapMode, DEFAULT_PKI_DIR, parse_direct_agent_endpoint};
use contracts::secret::REDACTED;
use model::{Error, Result};
use pki::DEFAULT_RENEW_BEFORE_SECS;
use serde::{Deserialize, Serialize};
use std::{fmt, path::PathBuf, time::Duration};
use zeroize::Zeroizing;

/// Optional file-based bootstrap settings (`GAMJA_CONTROLLER` / `GAMJA_AGENT` env takes precedence).
#[derive(Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapSettings {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub controller_seeds: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "contracts::secret::serialize_option_exposed"
    )]
    pub join_token: Option<contracts::SecretString>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pki_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_addr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_dir: Option<PathBuf>,
    /// Leaf DNS SANs requested at enrollment/renewal (`GAMJA_CERT_DNS` overrides).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cert_dns: Vec<String>,
    /// Leaf IP SANs requested at enrollment/renewal (`GAMJA_CERT_IPS` overrides).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cert_ips: Vec<String>,
}

impl fmt::Debug for BootstrapSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BootstrapSettings")
            .field("controller_seeds", &self.controller_seeds)
            .field("join_token", &self.join_token.as_ref().map(|_| REDACTED))
            .field("pki_dir", &self.pki_dir)
            .field("node_id", &self.node_id)
            .field("agent_addr", &self.agent_addr)
            .field("tls_dir", &self.tls_dir)
            .field("cert_dns", &self.cert_dns)
            .field("cert_ips", &self.cert_ips)
            .finish()
    }
}

impl BootstrapSettings {
    /// Resolve optional file bootstrap settings into [`BootstrapConfig`], falling back to
    /// [`BootstrapConfig::from_env`] when `settings` is `None`.
    pub fn resolve(settings: Option<&Self>, default_node_id: &str) -> Result<BootstrapConfig> {
        match settings {
            Some(boot) => boot.to_bootstrap_config(default_node_id),
            None => BootstrapConfig::from_env(),
        }
    }

    /// Validate and convert these file settings into [`BootstrapConfig`].
    pub fn to_bootstrap_config(&self, default_node_id: &str) -> Result<BootstrapConfig> {
        match (
            !self.controller_seeds.is_empty(),
            self.agent_addr.as_deref(),
        ) {
            (true, Some(_)) => Err(Error::InvalidArgument(
                "controller_seeds and agent_addr are mutually exclusive".into(),
            )),
            (false, None) => Err(Error::InvalidArgument(
                "must configure either GAMJA_CONTROLLER or GAMJA_AGENT".into(),
            )),
            (true, None) => {
                for ip in &self.cert_ips {
                    ip.parse::<std::net::IpAddr>()
                        .map_err(|e| Error::invalid_input("invalid bootstrap cert IP SAN", e))?;
                }
                Ok(BootstrapConfig {
                    mode: BootstrapMode::Cluster {
                        controller_seeds: self.controller_seeds.clone(),
                        join_token: self
                            .join_token
                            .as_ref()
                            .map(|t| Zeroizing::new(t.expose_secret().to_owned())),
                        pki_dir: self
                            .pki_dir
                            .clone()
                            .unwrap_or_else(|| PathBuf::from(DEFAULT_PKI_DIR)),
                        node_id: self
                            .node_id
                            .clone()
                            .unwrap_or_else(|| default_node_id.to_owned()),
                        dns_names: self.cert_dns.clone(),
                        ip_addrs: self.cert_ips.clone(),
                        renew_before_secs: DEFAULT_RENEW_BEFORE_SECS,
                        discover_wait_ms: 10_000,
                        background_poll_interval: Duration::from_secs(5),
                    },
                })
            }
            (false, Some(agent_addr)) => {
                let _ = parse_direct_agent_endpoint(agent_addr)?;
                let tls_dir = self.tls_dir.clone().ok_or(Error::InvalidArgument(
                    "direct agent_addr requires tls_dir (mTLS certificates)".into(),
                ))?;
                if !tls_dir.is_absolute() {
                    return Err(Error::InvalidArgument(
                        "tls_dir must be an absolute path".into(),
                    ));
                }
                Ok(BootstrapConfig {
                    mode: BootstrapMode::DirectAgent {
                        agent_addr: agent_addr.to_owned(),
                        tls_dir,
                    },
                })
            }
        }
    }

    /// Convert a [`BootstrapConfig`] back into serializable [`BootstrapSettings`].
    pub fn from_bootstrap_config(boot: BootstrapConfig) -> Self {
        match boot.mode {
            BootstrapMode::Cluster {
                controller_seeds,
                join_token,
                pki_dir,
                node_id,
                dns_names,
                ip_addrs,
                ..
            } => Self {
                controller_seeds,
                join_token: join_token.map(|t| contracts::SecretString::new(t.as_str())),
                pki_dir: Some(pki_dir),
                node_id: Some(node_id),
                agent_addr: None,
                tls_dir: None,
                cert_dns: dns_names,
                cert_ips: ip_addrs,
            },
            BootstrapMode::ClusterK8s {
                controller_seeds,
                pki_dir,
                node_id,
                dns_names,
                ip_addrs,
                ..
            } => Self {
                controller_seeds,
                join_token: None,
                pki_dir: Some(pki_dir),
                node_id: Some(node_id),
                agent_addr: None,
                tls_dir: None,
                cert_dns: dns_names,
                cert_ips: ip_addrs,
            },
            BootstrapMode::DirectAgent {
                agent_addr,
                tls_dir,
            } => Self {
                controller_seeds: Vec::new(),
                join_token: None,
                pki_dir: None,
                node_id: None,
                agent_addr: Some(agent_addr),
                tls_dir: Some(tls_dir),
                cert_dns: Vec::new(),
                cert_ips: Vec::new(),
            },
        }
    }
}

impl From<BootstrapConfig> for BootstrapSettings {
    fn from(boot: BootstrapConfig) -> Self {
        Self::from_bootstrap_config(boot)
    }
}

