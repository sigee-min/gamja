use super::{
    DEFAULT_K8S_SA_TOKEN_FILE, DEFAULT_PKI_DIR, ENV_CA_CERT_FILE, ENV_CA_SHA256_PIN,
    ENV_K8S_SA_TOKEN_FILE, parse_direct_agent_endpoint, parse_https_origin,
    pki_files::committed_ca_path,
};
use crate::control::read_file;
use contracts::{controller::MAX_DISCOVER_WAIT_MS, validation::MAX_PEM_BYTES};
use model::{Error, Result, env, hex::decode_array_lower};
use pki::{DEFAULT_RENEW_BEFORE_SECS, cert_pem_sha256_pin};
use std::{
    net::IpAddr,
    path::{Path, PathBuf},
    time::Duration,
};
use zeroize::Zeroizing;

/// Operating mode selected exclusively by `GAMJA_CONTROLLER` (Cluster) or `GAMJA_AGENT` (Direct).
#[derive(Clone)]
pub enum BootstrapMode {
    /// Mode A (Cluster): auto-enroll with `GAMJA_JOIN_TOKEN` (bare-metal/Compose) or detected
    /// Kubernetes Projected ServiceAccount JWT + pinned CA, renew certs in background, and
    /// dynamically watch controller discovery to hot-update [`crate::AgentPool`].
    Cluster {
        controller_seeds: Vec<String>,
        join_token: Option<Zeroizing<String>>,
        pki_dir: PathBuf,
        node_id: String,
        dns_names: Vec<String>,
        ip_addrs: Vec<String>,
        renew_before_secs: u64,
        discover_wait_ms: u64,
        background_poll_interval: Duration,
    },
    /// Mode A-K8s (Zero-Touch Kubernetes Cluster): auto-enroll over pinned-CA TLS via
    /// `POST /v1/ctrl/enroll-k8s` using a projected ServiceAccount JWT file (`k8s_sa_token_file`)
    /// and controller Root CA SHA-256 pin (`ca_sha256_pin`), then renew and discover identically
    /// to [`Self::Cluster`].
    ClusterK8s {
        controller_seeds: Vec<String>,
        k8s_sa_token_file: PathBuf,
        ca_sha256_pin: [u8; 32],
        pki_dir: PathBuf,
        node_id: String,
        dns_names: Vec<String>,
        ip_addrs: Vec<String>,
        renew_before_secs: u64,
        discover_wait_ms: u64,
        background_poll_interval: Duration,
    },
    /// Mode B (Direct Single-Node mTLS Bypass): connect directly to a single `gamja-agent:7000`
    /// over verified SPIFFE mTLS (`GAMJA_TLS_DIR`) without any `gamja-controller` dependency.
    DirectAgent {
        agent_addr: String,
        tls_dir: PathBuf,
    },
}

impl std::fmt::Debug for BootstrapMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Cluster {
                controller_seeds,
                pki_dir,
                node_id,
                ..
            } => f
                .debug_struct("Cluster")
                .field("controller_seeds", controller_seeds)
                .field("pki_dir", pki_dir)
                .field("node_id", node_id)
                .finish_non_exhaustive(),
            Self::ClusterK8s {
                controller_seeds,
                k8s_sa_token_file,
                pki_dir,
                node_id,
                ..
            } => f
                .debug_struct("ClusterK8s")
                .field("controller_seeds", controller_seeds)
                .field("k8s_sa_token_file", k8s_sa_token_file)
                .field("pki_dir", pki_dir)
                .field("node_id", node_id)
                .finish_non_exhaustive(),
            Self::DirectAgent {
                agent_addr,
                tls_dir,
                ..
            } => f
                .debug_struct("DirectAgent")
                .field("agent_addr", agent_addr)
                .field("tls_dir", tls_dir)
                .finish_non_exhaustive(),
        }
    }
}

/// Top-level bootstrap configuration loaded from environment variables or constructed programmatically.
#[derive(Clone, Debug)]
pub struct BootstrapConfig {
    pub mode: BootstrapMode,
}

impl BootstrapConfig {
    /// Parse bootstrap settings from process environment variables.
    ///
    /// Fails closed if BOTH `GAMJA_CONTROLLER` and `GAMJA_AGENT` are set, or if NEITHER is set.
    pub fn from_env() -> Result<Self> {
        Self::from_env_with(|key| std::env::var(key).ok())
    }

    /// Deterministic environment parser for unit and integration testing without global env mutation.
    pub fn from_env_with(get: impl Fn(&str) -> Option<String>) -> Result<Self> {
        let controller_raw = get(env::CONTROLLER).filter(|v| !v.trim().is_empty());
        let agent_raw = get(env::AGENT).filter(|v| !v.trim().is_empty());

        let mode = match (controller_raw, agent_raw) {
            (Some(_), Some(_)) => {
                return Err(Error::InvalidArgument(
                    "GAMJA_CONTROLLER and GAMJA_AGENT are mutually exclusive; set only one".into(),
                ));
            }
            (None, None) => {
                return Err(Error::InvalidArgument(
                    "must set either GAMJA_CONTROLLER (cluster mode) or GAMJA_AGENT (direct mode)"
                        .into(),
                ));
            }
            (Some(seeds_raw), None) => cluster_mode_from_env(&seeds_raw, &get)?,
            (None, Some(agent_str)) => direct_agent_mode_from_env(&agent_str, &get)?,
        };
        Ok(Self { mode })
    }
}

fn cluster_mode_from_env(
    seeds_raw: &str,
    get: &impl Fn(&str) -> Option<String>,
) -> Result<BootstrapMode> {
    let controller_seeds = parse_controller_seeds(seeds_raw)?;
    let join_token = get(env::JOIN_TOKEN)
        .filter(|v| !v.trim().is_empty())
        .map(|v| Zeroizing::new(v.trim().to_owned()));
    let pki_dir = PathBuf::from(
        get(env::PKI_DIR)
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_PKI_DIR.to_owned()),
    );
    if !pki_dir.is_absolute() {
        return Err(Error::InvalidArgument(
            "GAMJA_PKI_DIR must be an absolute path".into(),
        ));
    }
    let node_id = get(env::NODE_ID)
        .or_else(|| get("HOSTNAME"))
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| "gamja-node".to_owned());
    pki::validate_node_id(&node_id)?;
    let dns_names = split_csv(get(env::CERT_DNS));
    let ip_addrs = split_csv(get(env::CERT_IPS));
    for ip in &ip_addrs {
        ip.parse::<IpAddr>()
            .map_err(|e| Error::invalid_input("invalid IP in GAMJA_CERT_IPS", e))?;
    }
    let renew_before_secs = parse_u64_env(
        get(env::RENEW_BEFORE_SECS),
        DEFAULT_RENEW_BEFORE_SECS,
        "invalid GAMJA_RENEW_BEFORE_SECS",
    )?;
    let discover_wait_ms = parse_u64_env(
        get(env::DISCOVER_WAIT_MS),
        10_000,
        "invalid GAMJA_DISCOVER_WAIT_MS",
    )?;
    if discover_wait_ms > MAX_DISCOVER_WAIT_MS {
        return Err(Error::InvalidArgument(
            "invalid GAMJA_DISCOVER_WAIT_MS".into(),
        ));
    }
    let explicit_k8s_token = get(ENV_K8S_SA_TOKEN_FILE)
        .or_else(|| get(env::K8S_ENROLL_TOKEN_FILE))
        .filter(|v| !v.trim().is_empty())
        .map(|v| PathBuf::from(v.trim()));
    if let Some(path) = &explicit_k8s_token {
        if !path.is_absolute() {
            return Err(Error::InvalidArgument(
                "GAMJA_K8S_SA_TOKEN_FILE must be an absolute path".into(),
            ));
        }
        if join_token.is_some() {
            return Err(Error::InvalidArgument(
                "GAMJA_JOIN_TOKEN and GAMJA_K8S_SA_TOKEN_FILE are mutually exclusive".into(),
            ));
        }
    }
    let ca_pin = resolve_ca_pin_with(&pki_dir, get)?;
    if join_token.is_none()
        && let Some(ca_sha256_pin) = ca_pin
    {
        let token_file = explicit_k8s_token.or_else(|| {
            let default_path = Path::new(DEFAULT_K8S_SA_TOKEN_FILE);
            default_path.is_file().then(|| default_path.to_path_buf())
        });
        if let Some(k8s_sa_token_file) = token_file {
            return Ok(BootstrapMode::ClusterK8s {
                controller_seeds,
                k8s_sa_token_file,
                ca_sha256_pin,
                pki_dir,
                node_id,
                dns_names,
                ip_addrs,
                renew_before_secs,
                discover_wait_ms,
                background_poll_interval: Duration::from_secs(5),
            });
        }
    }
    Ok(BootstrapMode::Cluster {
        controller_seeds,
        join_token,
        pki_dir,
        node_id,
        dns_names,
        ip_addrs,
        renew_before_secs,
        discover_wait_ms,
        background_poll_interval: Duration::from_secs(5),
    })
}

pub(super) fn parse_ca_sha256_pin_hex(raw: &str) -> Result<[u8; 32]> {
    let pin = decode_array_lower::<32>(
        raw.trim(),
        "GAMJA_CA_SHA256_PIN must be 64 lowercase hex digits",
    )?;
    if pin == [0; 32] {
        return Err(Error::InvalidArgument(
            "GAMJA_CA_SHA256_PIN must be nonzero".into(),
        ));
    }
    Ok(pin)
}

pub(super) fn resolve_ca_pin_with(
    pki_dir: &Path,
    get: &impl Fn(&str) -> Option<String>,
) -> Result<Option<[u8; 32]>> {
    if let Some(raw) = get(ENV_CA_SHA256_PIN).filter(|v| !v.trim().is_empty()) {
        return Ok(Some(parse_ca_sha256_pin_hex(&raw)?));
    }
    if let Some(raw) = get(ENV_CA_CERT_FILE).filter(|v| !v.trim().is_empty()) {
        let path = PathBuf::from(raw.trim());
        if !path.is_absolute() {
            return Err(Error::InvalidArgument(
                "GAMJA_CA_CERT_FILE must be an absolute path".into(),
            ));
        }
        let pem = read_file(&path, MAX_PEM_BYTES)?;
        return Ok(Some(cert_pem_sha256_pin(&pem)?));
    }
    if let Some(persisted_ca) = committed_ca_path(pki_dir)? {
        let pem = read_file(&persisted_ca, MAX_PEM_BYTES)?;
        return Ok(Some(cert_pem_sha256_pin(&pem)?));
    }
    Ok(None)
}

fn direct_agent_mode_from_env(
    agent_str: &str,
    get: &impl Fn(&str) -> Option<String>,
) -> Result<BootstrapMode> {
    let (host, port) = parse_direct_agent_endpoint(agent_str.trim())?;
    let tls_dir = get(env::TLS_DIR)
        .filter(|v| !v.trim().is_empty())
        .map(PathBuf::from)
        .ok_or(Error::InvalidArgument(
            "GAMJA_AGENT direct mode requires GAMJA_TLS_DIR (mTLS certificates)".into(),
        ))?;
    if !tls_dir.is_absolute() {
        return Err(Error::InvalidArgument(
            "GAMJA_TLS_DIR must be an absolute path".into(),
        ));
    }
    let normalized = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    Ok(BootstrapMode::DirectAgent {
        agent_addr: normalized,
        tls_dir,
    })
}

fn parse_controller_seeds(seeds_raw: &str) -> Result<Vec<String>> {
    let controller_seeds: Vec<String> = seeds_raw
        .split(',')
        .map(|s| s.trim().trim_end_matches('/').to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    if controller_seeds.is_empty() {
        return Err(Error::InvalidArgument(
            "GAMJA_CONTROLLER contains no valid URLs".into(),
        ));
    }
    for seed in &controller_seeds {
        parse_https_origin(seed)?;
    }
    Ok(controller_seeds)
}

fn parse_u64_env(raw: Option<String>, default: u64, err_msg: &'static str) -> Result<u64> {
    match raw {
        Some(v) if !v.trim().is_empty() => v
            .trim()
            .parse::<u64>()
            .map_err(|e| Error::invalid_input(err_msg, e)),
        _ => Ok(default),
    }
}

fn split_csv(raw: Option<String>) -> Vec<String> {
    raw.as_deref()
        .map(model::text::split_csv)
        .unwrap_or_default()
}

