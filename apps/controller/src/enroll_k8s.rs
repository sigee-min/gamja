//! Zero-Touch Kubernetes Projected ServiceAccount JWT Auto-Enrollment (`POST /v1/ctrl/enroll-k8s`).
//!
//! Verifies:
//! 1. K8s Projected SA JWT (`aud = "gamja-enroll"` or configured audience, valid issuer,
//!    and `sub = "system:serviceaccount:<ns>:<fullname>-<component>"` allowlist).
//! 2. ECDSA P-256 Proof-of-Possession (`pubkey_sec1` + `pop_signature` over `enroll_k8s_pop_message`).
//! 3. Fail-closed DNS and IP SAN authorization bound to the verified workload identity
//!    (namespace, fullname prefix, role service names, verified JWT pod name, and loopback or
//!    authenticated TCP peer-bound IP SANs for `serverAuth` roles; zero DNS/IP SANs for
//!    `clientAuth`-only roles).
//! 4. Signs leaf cert with SPIFFE SAN `spiffe://gamja.local/role/<role>/id/<node_id>` and commits
//!    via Raft quorum (`ControllerCommand::RenewCert`).

use crate::{
    api::{ApiState, error_json, error_response, ok_json, propose_error_response},
    audit::AuditInput,
    ca,
    store::ControllerCommand,
};
use contracts::controller::{EnrollK8sRequest, EnrollReply, PeerRole};
use model::{
    Error, Result,
    fs::{read_bounded, read_text},
};
use pki::{
    LEAF_CERT_TTL_SECS, LeafCertSpec, enroll_k8s_pop_message,
    jwks::{
        AudClaim, DecodedJwk, MAX_JWKS_BYTES, SUPPORTED_JWKS_ALGORITHMS, parse_jwks,
        verify_jwt_with_jwks,
    },
    now_secs, verify_pop,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    net::IpAddr,
    path::{Path, PathBuf},
};
use transport::{
    ControllerHttpResponse,
    http_client::{HttpClient, HttpClientConfig, HttpRequest, Method, TlsMode},
};

pub const DEFAULT_K8S_ENROLL_AUDIENCE: &str = "gamja-enroll";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct K8sEnrollConfig {
    #[serde(default)]
    pub enabled: bool,
    pub namespace: String,
    pub fullname_prefix: String,
    #[serde(default = "default_aud")]
    pub audience: String,
    #[serde(default)]
    pub issuers: Vec<String>,
    #[serde(default)]
    pub jwks_json: Option<String>,
    #[serde(default)]
    pub jwks_file: Option<PathBuf>,
    #[serde(default)]
    pub jwks_url: Option<String>,
    #[serde(default)]
    pub allow_loopback_jwks: bool,
}

fn default_aud() -> String {
    DEFAULT_K8S_ENROLL_AUDIENCE.to_owned()
}

impl K8sEnrollConfig {
    pub fn load_for_state_dir(state_dir: &Path) -> Option<Self> {
        let cfg_path = state_dir.join("k8s-enroll.json");
        if cfg_path.is_file()
            && let Ok(txt) = read_text(&cfg_path, 256 * 1024)
            && let Ok(cfg) = serde_json::from_str::<Self>(&txt)
            && cfg.enabled
        {
            return Some(cfg);
        }
        Self::from_env_with(|k| std::env::var(k).ok())
    }

    pub fn from_env_with(get: impl Fn(&str) -> Option<String>) -> Option<Self> {
        let enabled = get("GAMJA_K8S_ENROLL_ENABLED").is_some_and(|v| {
            matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes")
        });
        if !enabled {
            return None;
        }
        let namespace = get("GAMJA_K8S_ENROLL_NAMESPACE")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "default".to_owned());
        let fullname_prefix = get("GAMJA_K8S_ENROLL_FULLNAME")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "gamja".to_owned());
        let audience = get("GAMJA_K8S_ENROLL_AUDIENCE")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(default_aud);
        let issuers = get("GAMJA_K8S_ENROLL_ISSUERS")
            .map(|s| {
                s.split(',')
                    .map(|i| i.trim().trim_end_matches('/').to_owned())
                    .filter(|i| !i.is_empty())
                    .collect()
            })
            .unwrap_or_else(|| vec!["https://kubernetes.default.svc.cluster.local".to_owned()]);
        Some(Self {
            enabled: true,
            namespace,
            fullname_prefix,
            audience,
            issuers,
            jwks_json: get("GAMJA_K8S_ENROLL_JWKS_JSON"),
            jwks_file: get("GAMJA_K8S_ENROLL_JWKS_FILE").map(PathBuf::from),
            jwks_url: get("GAMJA_K8S_ENROLL_JWKS_URL"),
            allow_loopback_jwks: false,
        })
    }
}

#[derive(Clone, Debug, Deserialize)]
struct K8sSaClaims {
    iss: String,
    sub: String,
    #[serde(default)]
    aud: AudClaim,
    #[serde(rename = "kubernetes.io", default)]
    kubernetes_io: Option<K8sIoClaim>,
}

#[derive(Clone, Debug, Deserialize)]
struct K8sIoClaim {
    #[serde(default)]
    namespace: Option<String>,
    #[serde(default)]
    pod: Option<K8sNameRef>,
}

#[derive(Clone, Debug, Deserialize)]
struct K8sNameRef {
    #[serde(default)]
    name: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedK8sWorkload {
    pub role: PeerRole,
    pub node_id: String,
    pub dns_names: Vec<String>,
    pub ip_addrs: Vec<IpAddr>,
}

pub(crate) fn handle_enroll_k8s(
    state: &ApiState,
    req: EnrollK8sRequest,
    peer_ip: Option<IpAddr>,
) -> ControllerHttpResponse {
    if let Err(err) = state.consensus.require_leader() {
        return propose_error_response(err);
    }
    if let Err(err) = req.validate() {
        return error_response(err);
    }
    let Some(cfg) = &state.k8s_enroll else {
        return error_json(403, "Kubernetes SA auto-enrollment is not enabled");
    };
    let verified = match verify_k8s_jwt_and_pop(cfg, &req, peer_ip) {
        Ok(workload) => workload,
        Err(err) => return error_response(err),
    };

    let _sign_guard = state.ca_sign_lock.lock();
    let now_s = now_secs();
    let now_ms = now_s.saturating_mul(1_000);
    let ca_root = match state.consensus.store().get_ca_root() {
        Ok(Some(root)) => root,
        Ok(None) => return error_json(503, "controller Root CA is not initialized"),
        Err(err) => return error_response(err),
    };
    let (signed, cert_record) = match ca::sign_workload_leaf(
        &ca_root,
        &LeafCertSpec {
            serial: ca_root.next_serial,
            role: verified.role,
            node_id: &verified.node_id,
            dns_names: &verified.dns_names,
            ip_addrs: &verified.ip_addrs,
            pubkey_sec1: &req.pubkey_sec1,
            ttl_secs: LEAF_CERT_TTL_SECS,
            now_unix_secs: now_s,
        },
    ) {
        Ok(pair) => pair,
        Err(err) => return error_response(err),
    };

    let audit = AuditInput {
        timestamp_ms: now_ms,
        actor: verified.node_id.clone(),
        actor_role: verified.role,
        action: "cert_enroll_k8s".into(),
        target: format!("{}:{}", verified.role.as_str(), verified.node_id),
        confirmation_digest: None,
        outcome: "ok".into(),
        detail: format!("serial={}", signed.serial),
    };

    let committed = match state.consensus.propose(ControllerCommand::RenewCert {
        cert_record: Box::new(cert_record),
        source_cert: None,
        audit: Box::new(audit),
    }) {
        Ok(outcome) => outcome,
        Err(err) => return propose_error_response(err),
    };
    if let Err(err) = committed.into_result() {
        return error_response(err);
    }

    ok_json(&EnrollReply {
        cluster_id: ca_root.cluster_id.clone(),
        role: verified.role,
        node_id: verified.node_id,
        serial: signed.serial,
        ca_cert_pem: ca_root.root_cert_pem.clone(),
        cert_pem: signed.cert_pem,
        issued_at_ms: signed.issued_at_ms,
        expires_at_ms: signed.expires_at_ms,
    })
}

pub fn verify_k8s_jwt_and_pop(
    cfg: &K8sEnrollConfig,
    req: &EnrollK8sRequest,
    peer_ip: Option<IpAddr>,
) -> Result<VerifiedK8sWorkload> {
    let pop_msg = enroll_k8s_pop_message(&req.jwt, &req.pubkey_sec1);
    verify_pop(&req.pubkey_sec1, &pop_msg, &req.pop_signature)?;

    let jwks = load_jwks(cfg)?;
    let claims: K8sSaClaims = verify_jwt_with_jwks(&req.jwt, &jwks, |val| {
        val.validate_aud = false;
        val.set_issuer(&cfg.issuers);
    })?;
    if !cfg.issuers.is_empty() && !cfg.issuers.iter().any(|iss| iss == &claims.iss) {
        return Err(Error::Unauthorized);
    }

    if !claims.aud.contains(&cfg.audience) {
        return Err(Error::Unauthorized);
    }
    let expected_prefix = format!("system:serviceaccount:{}:", cfg.namespace);
    let sa_name = claims
        .sub
        .strip_prefix(&expected_prefix)
        .ok_or(Error::Unauthorized)?;
    if let Some(k8s_ns) = claims
        .kubernetes_io
        .as_ref()
        .and_then(|k| k.namespace.as_deref())
        && k8s_ns != cfg.namespace
    {
        return Err(Error::Unauthorized);
    }

    let role = resolve_role_for_service_account(&cfg.fullname_prefix, sa_name)?;
    let verified_pod_name = claims
        .kubernetes_io
        .as_ref()
        .and_then(|k| k.pod.as_ref())
        .and_then(|p| p.name.as_deref())
        .filter(|n| !n.is_empty())
        .map(str::to_owned);
    let node_id = verified_pod_name
        .clone()
        .unwrap_or_else(|| req.node_id.clone());
    let (dns_names, ip_addrs) = authorize_k8s_sans(
        cfg,
        role,
        verified_pod_name.as_deref(),
        peer_ip,
        &req.dns_names,
        &req.ip_addrs,
    )?;
    Ok(VerifiedK8sWorkload {
        role,
        node_id,
        dns_names,
        ip_addrs,
    })
}

const SA_COMPONENT_ROLES: &[(&str, PeerRole)] = &[
    ("agent", PeerRole::Agent),
    ("controller", PeerRole::Controller),
    ("console-user", PeerRole::Console),
    ("console-admin", PeerRole::Console),
    ("gw-s3", PeerRole::GatewayS3),
    ("gw-nfs", PeerRole::GatewayNfs),
    ("gw-table", PeerRole::GatewayTable),
    ("gw-registry", PeerRole::GatewayRegistry),
    ("gw-webdav", PeerRole::GatewayWebdav),
    ("gw-sqs", PeerRole::GatewaySqs),
    ("gw-rdb", PeerRole::GatewayRdb),
    ("gw-function", PeerRole::GatewayFunction),
    ("gw-kvstore", PeerRole::GatewayKvstore),
    ("id-vault", PeerRole::IdVault),
    ("id", PeerRole::IdVault),
    ("autopilot", PeerRole::Autopilot),
    ("csi-node", PeerRole::CsiNode),
    ("csi-controller", PeerRole::CsiController),
    ("edge", PeerRole::Edge),
];

fn resolve_role_for_service_account(fullname: &str, sa_name: &str) -> Result<PeerRole> {
    let prefix = format!("{fullname}-");
    let component = sa_name.strip_prefix(&prefix).ok_or(Error::Unauthorized)?;
    SA_COMPONENT_ROLES
        .iter()
        .find_map(|(name, role)| (*name == component).then_some(*role))
        .ok_or(Error::Unauthorized)
}

fn role_service_suffixes(role: PeerRole) -> &'static [&'static str] {
    match role {
        PeerRole::Agent => &["agent", "agent-headless"],
        PeerRole::Controller => &["controller", "controller-headless"],
        PeerRole::Autopilot => &["autopilot"],
        PeerRole::Console => &["console-user", "console-admin"],
        PeerRole::GatewayS3 => &["gw-s3"],
        PeerRole::GatewayTable => &["gw-table"],
        PeerRole::GatewayRegistry => &["gw-registry"],
        PeerRole::GatewayWebdav => &["gw-webdav"],
        PeerRole::GatewaySqs => &["gw-sqs"],
        PeerRole::GatewayRdb => &["gw-rdb"],
        PeerRole::GatewayFunction => &["gw-function"],
        PeerRole::GatewayKvstore => &["gw-kvstore"],
        PeerRole::IdVault => &["id-vault"],
        PeerRole::GatewayNfs
        | PeerRole::CsiNode
        | PeerRole::CsiController
        | PeerRole::CliAdmin
        | PeerRole::Edge => &[],
    }
}

/// Fail-closed SAN authorization bound to verified Kubernetes workload identity.
///
/// - `clientAuth`-only roles (`!role.needs_server_auth()`) may not request any DNS or IP SANs.
/// - `serverAuth` roles may only request:
///   - DNS SANs matching their role-derived Kubernetes Service names (`<fullname>-<svc>`,
///     `<svc>.<ns>`, `<svc>.<ns>.svc`, `<svc>.<ns>.svc.cluster.local`), and when the signed JWT
///     includes `kubernetes.io.pod.name`, that verified pod name and its pod-scoped service FQDNs
///     (`<pod>.<svc>[.<ns>[.svc[.cluster.local]]]`). Caller-supplied `node_id` is never trusted
///     for DNS SAN authorization.
///   - Loopback IP SANs (`127.0.0.1`, `::1`), or a non-loopback unicast IP SAN that matches the
///     authenticated TCP connection peer IP observed by the controller listener (canonicalized for
///     dual-stack IPv4-mapped IPv6 sockets). Arbitrary caller-supplied IPs, unspecified/multicast
///     addresses, or non-loopback IPs without an observed matching peer IP are rejected fail-closed.
fn authorize_k8s_sans(
    cfg: &K8sEnrollConfig,
    role: PeerRole,
    verified_pod_name: Option<&str>,
    peer_ip: Option<IpAddr>,
    requested_dns: &[String],
    requested_ips: &[String],
) -> Result<(Vec<String>, Vec<IpAddr>)> {
    let parsed_ips = LeafCertSpec::parse_ip_sans(requested_ips)?;
    if !role.needs_server_auth() {
        if !requested_dns.is_empty() || !parsed_ips.is_empty() {
            return Err(Error::Unauthorized);
        }
        return Ok((Vec::new(), Vec::new()));
    }

    let allowed_dns = allowed_dns_sans_for_workload(cfg, role, verified_pod_name);
    let mut authorized_dns = Vec::with_capacity(requested_dns.len());
    for raw in requested_dns {
        let normalized = raw.strip_suffix('.').unwrap_or(raw).to_ascii_lowercase();
        if !allowed_dns.contains(&normalized) {
            return Err(Error::Unauthorized);
        }
        authorized_dns.push(normalized);
    }

    let canonical_peer_ip = peer_ip
        .map(|ip| ip.to_canonical())
        .filter(|ip| !ip.is_unspecified() && !ip.is_multicast());
    for ip in &parsed_ips {
        let canonical = ip.to_canonical();
        if canonical.is_unspecified() || canonical.is_multicast() {
            return Err(Error::Unauthorized);
        }
        let allowed = canonical.is_loopback()
            || canonical_peer_ip.is_some_and(|observed| observed == canonical);
        if !allowed {
            return Err(Error::Unauthorized);
        }
    }

    Ok((authorized_dns, parsed_ips))
}

fn allowed_dns_sans_for_workload(
    cfg: &K8sEnrollConfig,
    role: PeerRole,
    verified_pod_name: Option<&str>,
) -> BTreeSet<String> {
    let mut allowed = BTreeSet::new();
    let prefix = cfg.fullname_prefix.to_ascii_lowercase();
    let ns = cfg.namespace.to_ascii_lowercase();
    let pod = verified_pod_name.map(str::to_ascii_lowercase);
    if let Some(ref pod_name) = pod {
        allowed.insert(pod_name.clone());
    }
    for suffix in role_service_suffixes(role) {
        let svc = format!("{prefix}-{suffix}");
        insert_k8s_service_dns(&mut allowed, &svc, &ns);
        if let Some(ref pod_name) = pod {
            let pod_svc = format!("{pod_name}.{svc}");
            insert_k8s_service_dns(&mut allowed, &pod_svc, &ns);
        }
    }
    allowed
}

fn insert_k8s_service_dns(allowed: &mut BTreeSet<String>, host: &str, ns: &str) {
    allowed.insert(host.to_owned());
    allowed.insert(format!("{host}.{ns}"));
    allowed.insert(format!("{host}.{ns}.svc"));
    allowed.insert(format!("{host}.{ns}.svc.cluster.local"));
}

fn load_jwks(cfg: &K8sEnrollConfig) -> Result<Vec<DecodedJwk>> {
    if let Some(json) = &cfg.jwks_json {
        return parse_jwks(json.as_bytes(), SUPPORTED_JWKS_ALGORITHMS);
    }
    if let Some(path) = &cfg.jwks_file {
        let raw = read_bounded(path, MAX_JWKS_BYTES)?;
        return parse_jwks(&raw, SUPPORTED_JWKS_ALGORITHMS);
    }
    if let Some(url) = &cfg.jwks_url {
        contracts::ssrf::validate_external_url(url, cfg.allow_loopback_jwks)?;
        let client = HttpClient::new(HttpClientConfig {
            tls: TlsMode::WebPki,
            https_only: !cfg.allow_loopback_jwks,
            max_response_bytes: MAX_JWKS_BYTES,
            ..HttpClientConfig::default()
        })?;
        let resp = client
            .send_blocking(HttpRequest::new(Method::GET, url.clone()))
            .map_err(|_| Error::Unauthorized)?;
        if !resp.status.is_success() {
            return Err(Error::Unauthorized);
        }
        return parse_jwks(&resp.body, SUPPORTED_JWKS_ALGORITHMS);
    }
    Err(Error::Unauthorized)
}

#[cfg(test)]
mod tests;
