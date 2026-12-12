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

const MAX_PEM_BYTES: usize = 256 * 1024;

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
    let certs = pki::tls::parse_cert_chain(&cert_pem)?;
    let key = PrivateKeyDer::from_pem_slice(&key_pem).map_err(|e| {
        Error::InvalidArgument(format!("invalid server private key PEM: {e}").into())
    })?;
    let mut cfg = ServerConfig::builder_with_provider(pki::tls::ring_crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| Error::backend_message(format!("rustls server protocol versions: {e}")))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| {
            Error::InvalidArgument(format!("invalid downstream TLS certificate/key: {e}").into())
        })?;
    cfg.alpn_protocols = alpn_protocols;
    Ok(Arc::new(cfg))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn certificate_names_keep_first_spelling_with_one_insert_per_input() {
        let mut hosts: Vec<_> = (0..1000)
            .rev()
            .map(|i| format!("Tenant-{i}.example"))
            .collect();
        let mut expected = vec!["localhost".to_owned(), "127.0.0.1".into(), "::1".into()];
        expected.extend(hosts.iter().cloned());
        hosts.extend(
            [
                "tenant-9.example",
                "LOCALHOST",
                "127.0.0.1",
                " [::1] ",
                "0:0:0:0:0:0:0:1",
                " ",
            ]
            .map(String::from),
        );
        NAME_INSERTS.set(0);
        let names = required_downstream_names(&hosts).expect("valid names");
        assert_eq!(NAME_INSERTS.get(), hosts.len() - 1);
        assert_eq!(
            names.iter().map(|n| n.to_str()).collect::<Vec<_>>(),
            expected
        );
        assert!(required_downstream_names(&["bad host".into()]).is_err());
    }

    fn make_edge_cert_material(serial: u64, node_id: &str) -> (CaAuthority, String, String) {
        let now = model::time::now_secs();
        let (_mat, ca) = CaAuthority::generate("test-cluster", now).expect("root ca");
        let (cert, key) = issue_edge_cert(&ca, serial, node_id);
        (ca, cert, key)
    }

    fn issue_edge_cert(ca: &CaAuthority, serial: u64, node_id: &str) -> (String, String) {
        let now = model::time::now_secs();
        let kp = generate_keypair_and_pop(|_| b"edge-pop".to_vec()).expect("keypair");
        let leaf = ca
            .sign_leaf(&LeafCertSpec {
                serial,
                role: PeerRole::Edge,
                node_id,
                dns_names: &[],
                ip_addrs: &[],
                pubkey_sec1: &kp.pubkey_sec1,
                ttl_secs: LEAF_CERT_TTL_SECS,
                now_unix_secs: now,
            })
            .expect("sign leaf");
        (leaf.cert_pem, kp.key_pem.to_string())
    }

    #[test]
    fn downstream_parsers_agree_on_chains_and_key_mismatches() {
        let (ca, leaf, key) = make_edge_cert_material(10, "edge");
        let (_, wrong_key) = issue_edge_cert(&ca, 11, "other");
        let chain = format!("{leaf}\n{}", ca.cert_pem());
        let dir = tempfile::tempdir().expect("tempdir");
        let cert_path = dir.path().join("cert.pem");
        let key_path = dir.path().join("key.pem");
        let server = |cert: &[u8], key: &[u8]| {
            model::fs::atomic_write(&cert_path, cert, None).expect("cert");
            model::fs::atomic_write(&key_path, key, Some(0o600)).expect("key");
            build_downstream_rustls_server_config(&cert_path, &key_path)
        };
        let parsed = parse_cert_key_pem(chain.as_bytes(), key.as_bytes()).expect("chain");
        assert_eq!(parsed.intermediates().len(), 1);
        assert!(server(chain.as_bytes(), key.as_bytes()).is_ok());
        for (cert, private_key, diagnostic) in [
            (
                "",
                key.as_str(),
                "client certificate PEM contains no certificates",
            ),
            (
                "-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n",
                key.as_str(),
                "invalid client certificate PEM",
            ),
            (
                chain.as_str(),
                wrong_key.as_str(),
                "invalid certificate/key pair",
            ),
        ] {
            let err = parse_cert_key_pem(cert.as_bytes(), private_key.as_bytes())
                .expect_err("invalid pair");
            assert!(err.to_string().contains(diagnostic), "{err}");
            assert!(server(cert.as_bytes(), private_key.as_bytes()).is_err());
        }
    }

    #[test]
    fn downstream_auto_tls_persists_and_reuses_cert() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (c1, k1) =
            ensure_downstream_tls_files(None, None, dir.path(), &["edge.gamja.local".into()])
                .expect("generate");
        let pem1 = model::fs::read_bounded(&c1, MAX_PEM_BYTES).expect("read cert");
        let (c2, k2) = ensure_downstream_tls_files(None, None, dir.path(), &[]).expect("reuse");
        assert_eq!(c1, c2);
        assert_eq!(k1, k2);
        let pem2 = model::fs::read_bounded(&c2, MAX_PEM_BYTES).expect("read cert 2");
        assert_eq!(pem1, pem2);
    }

    #[test]
    fn downstream_auto_tls_replaces_cache_missing_configured_public_host() {
        use rustls::RootCertStore;
        use rustls::client::{WebPkiServerVerifier, danger::ServerCertVerifier};
        use rustls::pki_types::UnixTime;

        let dir = tempfile::tempdir().expect("tempdir");
        let (cert_path, _) =
            ensure_downstream_tls_files(None, None, dir.path(), &[]).expect("initial cert");
        let stale_pem = model::fs::read_bounded(&cert_path, MAX_PEM_BYTES).expect("read cert");

        let public_host = "data.example.invalid";
        let mut cfg = crate::config::EdgeConfig::default();
        cfg.apply_env(|key| (key == model::env::EDGE_PUBLIC_HOST).then(|| public_host.to_owned()))
            .expect("apply public host");
        cfg.validate().expect("valid config");
        let names = cfg.configured_dns_sans();
        let (cert_path, _) =
            ensure_downstream_tls_files(None, None, dir.path(), &names).expect("replace cert");
        let new_pem = model::fs::read_bounded(&cert_path, MAX_PEM_BYTES).expect("read new cert");
        assert_ne!(stale_pem, new_pem);

        // Verify against the exported CA and the actual configured DNS name, just as a
        // normal TLS client does. An unrelated name must still fail verification.
        let chain = pki::tls::parse_cert_chain(&new_pem).expect("chain");
        assert_eq!(chain.len(), 2);
        let mut roots = RootCertStore::empty();
        roots.add(chain[1].clone()).expect("trust local CA");
        let verifier = WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            pki::tls::ring_crypto_provider(),
        )
        .build()
        .expect("verifier");
        let now =
            UnixTime::since_unix_epoch(std::time::Duration::from_secs(model::time::now_secs()));
        for host in [public_host, "localhost", "127.0.0.1", "::1"] {
            verifier
                .verify_server_cert(
                    &chain[0],
                    &[],
                    &pki::tls::parse_server_name(host).unwrap(),
                    &[],
                    now,
                )
                .expect("valid chain and hostname");
        }
        assert!(
            verifier
                .verify_server_cert(
                    &chain[0],
                    &[],
                    &pki::tls::parse_server_name("other.example.invalid").unwrap(),
                    &[],
                    now,
                )
                .is_err()
        );

        let (reused, _) =
            ensure_downstream_tls_files(None, None, dir.path(), &names).expect("reuse new cert");
        assert_eq!(
            model::fs::read_bounded(&reused, MAX_PEM_BYTES).expect("read reused cert"),
            new_pem
        );
    }

    #[test]
    fn downstream_auto_tls_regenerates_expired_cache() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cert_file = dir.path().join("edge.crt");
        let key_file = dir.path().join("edge.key");

        let now = model::time::now_secs();
        let past = now.saturating_sub(7200);
        let (_mat, ca) = CaAuthority::generate("expired-ca", past).expect("ca");
        let kp = generate_keypair_and_pop(|_| b"expired".to_vec()).expect("kp");
        let leaf = ca
            .sign_leaf(&LeafCertSpec {
                serial: 99,
                role: PeerRole::Edge,
                node_id: "expired-edge",
                dns_names: &["localhost".into()],
                ip_addrs: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
                pubkey_sec1: &kp.pubkey_sec1,
                ttl_secs: 60,
                now_unix_secs: past,
            })
            .expect("sign expired");
        model::fs::atomic_write(&cert_file, leaf.cert_pem.as_bytes(), Some(0o644)).expect("write");
        model::fs::atomic_write(&key_file, kp.key_pem.as_bytes(), Some(0o600)).expect("write");

        let (c, k) = ensure_downstream_tls_files(None, None, dir.path(), &[]).expect("regen");
        let new_cert = model::fs::read_bounded(&c, MAX_PEM_BYTES).expect("read");
        let new_key = model::fs::read_bounded(&k, MAX_PEM_BYTES).expect("read");
        assert_ne!(new_cert, leaf.cert_pem.as_bytes());
        assert!(parse_cert_key_pem(&new_cert, &new_key).is_ok());
        assert!(validate_leaf_not_expired(&new_cert, model::time::now_secs()).is_ok());
    }

    #[test]
    fn downstream_auto_tls_regenerates_mismatched_cache() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cert_file = dir.path().join("edge.crt");
        let key_file = dir.path().join("edge.key");

        let (ca, cert_a, _key_a) = make_edge_cert_material(21, "edge-a");
        let (_cert_b, key_b) = issue_edge_cert(&ca, 22, "edge-b");
        model::fs::atomic_write(&cert_file, cert_a.as_bytes(), Some(0o644)).expect("write");
        model::fs::atomic_write(&key_file, key_b.as_bytes(), Some(0o600)).expect("write");

        let (c, k) = ensure_downstream_tls_files(None, None, dir.path(), &[]).expect("regen");
        let new_cert = model::fs::read_bounded(&c, MAX_PEM_BYTES).expect("read");
        let new_key = model::fs::read_bounded(&k, MAX_PEM_BYTES).expect("read");
        assert_ne!(new_cert, cert_a.as_bytes());
        assert!(parse_cert_key_pem(&new_cert, &new_key).is_ok());
    }
}
