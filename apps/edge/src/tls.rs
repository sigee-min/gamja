#![forbid(unsafe_code)]
//! TLS material management for `gamja-edge`:
//! - One-time `rustls` `ring` crypto provider installation before `Server::new()`.
//! - Upstream cluster mTLS lives in [`crate::upstream_tls`] on the shared
//!   `gateway_kit::http::ClusterTlsSlot` (no edge-local client config).
//! - Auto-generated self-signed downstream leaf cert persisted under `/run/gamja/edge-tls`
//!   using workspace `pki` crates and crash-safe `model::fs::atomic_write`.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Once};

use model::{Error, Result};
use pingora_core::utils::tls::CertKey;
use pki::{
    CaAuthority, LEAF_CERT_TTL_SECS, LeafCertSpec, PeerRole, cert_not_after_unix_secs,
    generate_keypair_and_pop,
};
use rustls::ServerConfig;
use rustls::client::verify_server_name;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::server::ParsedCertificate;
use rustls::sign::CertifiedKey;

use gateway_kit::http::MAX_TLS_PEM_BYTES as MAX_PEM_BYTES;

static RING_PROVIDER_INIT: Once = Once::new();

/// Install `rustls::crypto::ring::default_provider()` once before Pingora `Server::new()`.
pub fn install_rustls_ring_provider() {
    RING_PROVIDER_INIT.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// Parse PEM certificate chain + PEM private key into Pingora's `CertKey`,
/// verifying that the leaf certificate public key matches the private key.
pub fn parse_cert_key_pem(cert_pem: &[u8], key_pem: &[u8]) -> Result<CertKey> {
    use pki::tls::CertChainError;
    let certs_der = pki::tls::parse_cert_chain(cert_pem).map_err(|e| match e {
        CertChainError::Empty => {
            Error::InvalidArgument("client certificate PEM contains no certificates".into())
        }
        CertChainError::Malformed(e) => {
            Error::InvalidArgument(format!("invalid client certificate PEM: {e}").into())
        }
    })?;
    let key = PrivateKeyDer::from_pem_slice(key_pem).map_err(|e| {
        Error::InvalidArgument(format!("invalid client private key PEM: {e}").into())
    })?;
    let key_secret = key.secret_der().to_vec();
    let certified =
        CertifiedKey::from_der(certs_der, key, &rustls::crypto::ring::default_provider()).map_err(
            |e| Error::InvalidArgument(format!("invalid certificate/key pair: {e}").into()),
        )?;
    certified.keys_match().map_err(|e| {
        Error::InvalidArgument(format!("certificate and private key do not match: {e}").into())
    })?;
    let certs: Vec<Vec<u8>> = certified
        .cert
        .into_iter()
        .map(|c| c.as_ref().to_vec())
        .collect();
    Ok(CertKey::new(certs, key_secret))
}

/// Verify that the leaf certificate in `cert_pem` is not expired at `now_unix_secs`.
pub fn validate_leaf_not_expired(cert_pem: &[u8], now_unix_secs: u64) -> Result<()> {
    let leaf = CertificateDer::pem_slice_iter(cert_pem)
        .next()
        .ok_or_else(|| Error::InvalidArgument("certificate PEM contains no certificates".into()))?
        .map_err(|e| Error::InvalidArgument(format!("invalid certificate PEM: {e}").into()))?;
    let not_after = cert_not_after_unix_secs(leaf.as_ref())?;
    if now_unix_secs >= not_after {
        return Err(Error::InvalidArgument(
            format!("certificate expired (notAfter={not_after}, now={now_unix_secs})").into(),
        ));
    }
    Ok(())
}

/// ALPN protocol identifier required by PostgreSQL 17 `sslnegotiation=direct` clients.
pub const PG_DIRECT_TLS_ALPN: &[u8] = b"postgresql";

/// Build a `rustls::ServerConfig` for external TCP TLS termination (`:5432` STARTTLS / `:6379`).
pub fn build_downstream_rustls_server_config(
    cert_path: &Path,
    key_path: &Path,
) -> Result<Arc<ServerConfig>> {
    build_downstream_rustls_server_config_with_alpn(cert_path, key_path, Vec::new())
}

/// Build a `rustls::ServerConfig` for PostgreSQL 17 direct TLS (`:5432`) that negotiates
/// ALPN `postgresql`.
pub fn build_downstream_pg_direct_rustls_server_config(
    cert_path: &Path,
    key_path: &Path,
) -> Result<Arc<ServerConfig>> {
    build_downstream_rustls_server_config_with_alpn(
        cert_path,
        key_path,
        vec![PG_DIRECT_TLS_ALPN.to_vec()],
    )
}

fn build_downstream_rustls_server_config_with_alpn(
    cert_path: &Path,
    key_path: &Path,
    alpn_protocols: Vec<Vec<u8>>,
) -> Result<Arc<ServerConfig>> {
    let cert_pem = model::fs::read_bounded(cert_path, MAX_PEM_BYTES)?;
    let key_pem = model::fs::read_bounded(key_path, MAX_PEM_BYTES)?;
    pki::tls::server_tls_config(&cert_pem, &key_pem, alpn_protocols)
}

/// Resolve downstream TLS `(cert_path, key_path)`, auto-generating and persisting a
/// self-signed ECDSA P-256 certificate under `auto_dir` (default `/run/gamja/edge-tls`)
/// when explicit paths are not configured.
pub fn ensure_downstream_tls_files(
    cert_path: Option<&Path>,
    key_path: Option<&Path>,
    auto_dir: &Path,
    dns_sans: &[String],
) -> Result<(PathBuf, PathBuf)> {
    match (cert_path, key_path) {
        (Some(c), Some(k)) => {
            let cert_bytes = model::fs::read_bounded(c, MAX_PEM_BYTES)?;
            let key_bytes = model::fs::read_bounded(k, MAX_PEM_BYTES)?;
            let _ = parse_cert_key_pem(&cert_bytes, &key_bytes)?;
            Ok((c.to_path_buf(), k.to_path_buf()))
        }
        (Some(_), None) | (None, Some(_)) => Err(Error::InvalidArgument(
            "both downstream TLS cert and key paths must be set together".into(),
        )),
        (None, None) => {
            let required_names = required_downstream_names(dns_sans)?;
            let cert_file = auto_dir.join("edge.crt");
            let key_file = auto_dir.join("edge.key");
            if cert_file.exists()
                && key_file.exists()
                && let (Ok(cb), Ok(kb)) = (
                    model::fs::read_bounded(&cert_file, MAX_PEM_BYTES),
                    model::fs::read_bounded(&key_file, MAX_PEM_BYTES),
                )
                && parse_cert_key_pem(&cb, &kb).is_ok()
                && validate_leaf_not_expired(&cb, model::time::now_secs()).is_ok()
                && cert_covers_names(&cb, &required_names)
            {
                return Ok((cert_file, key_file));
            }
            generate_and_persist_self_signed(&cert_file, &key_file, auto_dir, &required_names)?;
            Ok((cert_file, key_file))
        }
    }
}

/// The same required names drive both certificate issuance and cache validation.
fn required_downstream_names(hosts: &[String]) -> Result<Vec<ServerName<'static>>> {
    let mut names = vec![
        pki::tls::parse_server_name("localhost")?,
        IpAddr::V4(Ipv4Addr::LOCALHOST).into(),
        IpAddr::V6(Ipv6Addr::LOCALHOST).into(),
    ];
    // ServerName hashes DNS names case-insensitively and IPs by address.
    let mut seen: HashSet<_> = names.iter().cloned().collect();
    for host in hosts.iter().map(|h| h.trim()).filter(|h| !h.is_empty()) {
        let name = pki::tls::parse_server_name(host)?;
        #[cfg(test)]
        NAME_INSERTS.set(NAME_INSERTS.get() + 1);
        if seen.insert(name.clone()) {
            names.push(name);
        }
    }
    Ok(names)
}

fn cert_covers_names(cert_pem: &[u8], names: &[ServerName<'_>]) -> bool {
    let Some(Ok(leaf)) = CertificateDer::pem_slice_iter(cert_pem).next() else {
        return false;
    };
    let Ok(cert) = ParsedCertificate::try_from(&leaf) else {
        return false;
    };
    names
        .iter()
        .all(|name| verify_server_name(&cert, name).is_ok())
}

fn generate_and_persist_self_signed(
    cert_file: &Path,
    key_file: &Path,
    auto_dir: &Path,
    required_names: &[ServerName<'_>],
) -> Result<()> {
    model::fs::private_dir(auto_dir)?;
    let now = model::time::now_secs();
    let (_root_mat, ca) = CaAuthority::generate("edge-selfsigned", now)?;
    let kp = generate_keypair_and_pop(|_| b"gamja-edge-downstream".to_vec())?;

    let mut sans = Vec::new();
    let mut ip_sans = Vec::new();
    for name in required_names {
        match name {
            ServerName::DnsName(dns) => sans.push(dns.as_ref().to_owned()),
            ServerName::IpAddress(ip) => ip_sans.push((*ip).into()),
            _ => return Err(Error::InvalidArgument("unsupported TLS server name".into())),
        }
    }
    let leaf = ca.sign_leaf(&LeafCertSpec {
        serial: 2,
        role: PeerRole::GatewayS3,
        node_id: "gamja-edge-local",
        dns_names: &sans,
        ip_addrs: &ip_sans,
        pubkey_sec1: &kp.pubkey_sec1,
        ttl_secs: LEAF_CERT_TTL_SECS,
        now_unix_secs: now,
    })?;

    // Write full chain (leaf + local CA) so TLS clients inspecting the chain see the issuer.
    let mut full_chain = leaf.cert_pem;
    if !full_chain.ends_with('\n') {
        full_chain.push('\n');
    }
    full_chain.push_str(ca.cert_pem());

    model::fs::atomic_write(cert_file, full_chain.as_bytes(), Some(0o644))?;
    model::fs::atomic_write(key_file, kp.key_pem.as_bytes(), Some(0o600))?;
    Ok(())
}

#[cfg(test)]
thread_local! { static NAME_INSERTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }

