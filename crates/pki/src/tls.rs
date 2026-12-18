use crate::ALPN_GJRPC01;
use model::{Error, Result};
use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    client::danger::ServerCertVerifier,
    crypto::{CryptoProvider, WebPkiSupportedAlgorithms},
    pki_types::{
        CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime, pem::PemObject,
    },
    server::WebPkiClientVerifier,
    sign::CertifiedKey,
};
use std::{net::IpAddr, sync::Arc, time::Duration};

mod cluster_http;
pub use cluster_http::{
    CLUSTER_HTTP_PEER_POLICY, ClusterHttpTls, ClusterPeerMaterial, ClusterPeerPolicy,
    client_http_mtls_config, cluster_http_mtls,
};

/// TLS ALPN protocol identifier for HTTP/2 (`h2`) internal mTLS upstreams.
pub const ALPN_H2: &[u8] = b"h2";

/// TLS ALPN protocol identifier for `:7443` HTTPS/1.1 controller control plane.
pub const ALPN_HTTP11: &[u8] = b"http/1.1";

fn invalid() -> Error {
    Error::InvalidArgument("invalid peer TLS credentials".into())
}

/// Shared `ring`-backed `rustls` crypto provider.
pub fn ring_crypto_provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Shared `ring`-backed WebPKI signature verification algorithms.
pub fn ring_signature_algorithms() -> WebPkiSupportedAlgorithms {
    rustls::crypto::ring::default_provider().signature_verification_algorithms
}

/// Shared client mTLS configuration built once from CA + leaf cert + private key PEMs.
#[derive(Clone)]
pub struct ClientTlsConfig {
    /// TLS 1.3 mTLS config for `:7000` `GJRPC01` (TCP mux).
    pub rpc_config: Arc<ClientConfig>,
    /// TLS mTLS config for `:7443` HTTPS/1.1 `gamja-controller` API.
    pub http_config: Arc<ClientConfig>,
}

/// Build a server-side `rustls::ServerConfig` (no client auth) with the canonical `ring`
/// provider, safe default protocol versions, and optional ALPN protocols.
pub fn server_tls_config(
    cert_pem: &[u8],
    key_pem: &[u8],
    alpn_protocols: Vec<Vec<u8>>,
) -> Result<Arc<ServerConfig>> {
    let certs = parse_cert_chain(cert_pem).map_err(|err| match err {
        CertChainError::Empty => {
            Error::InvalidArgument("TLS certificate PEM contains no certificates".into())
        }
        CertChainError::Malformed(e) => {
            Error::InvalidArgument(format!("invalid TLS certificate PEM: {e}").into())
        }
    })?;
    let key = PrivateKeyDer::from_pem_slice(key_pem)
        .map_err(|e| Error::InvalidArgument(format!("invalid TLS private key PEM: {e}").into()))?;
    let mut cfg = ServerConfig::builder_with_provider(ring_crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| Error::InvalidArgument(format!("TLS protocol version error: {e}").into()))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| Error::InvalidArgument(format!("TLS server config error: {e}").into()))?;
    cfg.alpn_protocols = alpn_protocols;
    Ok(Arc::new(cfg))
}

/// Build a server-side `tokio_rustls::TlsAcceptor` (no client auth) with the canonical `ring`
/// provider and safe default protocol versions.
pub fn server_tls(cert_pem: &[u8], key_pem: &[u8]) -> Result<tokio_rustls::TlsAcceptor> {
    Ok(tokio_rustls::TlsAcceptor::from(server_tls_config(
        cert_pem,
        key_pem,
        Vec::new(),
    )?))
}

/// Build a strict TLS 1.3 mTLS [`tokio_rustls::TlsAcceptor`] for `:7000` `GJRPC01`.
pub fn server(
    certificate: &[u8],
    key: &[u8],
    client_ca: &[u8],
) -> Result<tokio_rustls::TlsAcceptor> {
    let config = server_config(
        certificate,
        key,
        client_ca,
        false,
        vec![ALPN_GJRPC01.to_vec()],
        true,
    )?;
    Ok(tokio_rustls::TlsAcceptor::from(config))
}

/// Build a strict mTLS [`rustls::ServerConfig`] advertising `h2` preferred with `http/1.1`
/// fallback (mandatory client certificate verification against `client_ca`).
pub fn server_http_mtls_config(
    certificate: &[u8],
    key: &[u8],
    client_ca: &[u8],
) -> Result<Arc<ServerConfig>> {
    server_config(
        certificate,
        key,
        client_ca,
        false,
        vec![ALPN_H2.to_vec(), ALPN_HTTP11.to_vec()],
        false,
    )
}

/// Build a strict mTLS [`tokio_rustls::TlsAcceptor`] advertising `h2` preferred with `http/1.1`
/// fallback (mandatory client certificate verification against `client_ca`).
pub fn server_http_mtls(
    certificate: &[u8],
    key: &[u8],
    client_ca: &[u8],
) -> Result<tokio_rustls::TlsAcceptor> {
    let config = server_http_mtls_config(certificate, key, client_ca)?;
    Ok(tokio_rustls::TlsAcceptor::from(config))
}

/// Build a strict mTLS [`tokio_rustls::TlsAcceptor`] advertising `http/1.1` ALPN
/// (mandatory client certificate verification against `client_ca`).
pub fn server_http11_mtls(
    certificate: &[u8],
    key: &[u8],
    client_ca: &[u8],
) -> Result<tokio_rustls::TlsAcceptor> {
    let config = server_config(
        certificate,
        key,
        client_ca,
        false,
        vec![ALPN_HTTP11.to_vec()],
        false,
    )?;
    Ok(tokio_rustls::TlsAcceptor::from(config))
}

/// Build a [`tokio_rustls::TlsAcceptor`] with required or optional client certificate authentication.
pub fn server_with_client_auth(
    certificate: &[u8],
    key: &[u8],
    client_ca: &[u8],
    allow_unauthenticated: bool,
) -> Result<tokio_rustls::TlsAcceptor> {
    let alpn = if allow_unauthenticated {
        vec![ALPN_HTTP11.to_vec()]
    } else {
        vec![ALPN_GJRPC01.to_vec()]
    };
    let config = server_config(
        certificate,
        key,
        client_ca,
        allow_unauthenticated,
        alpn,
        !allow_unauthenticated,
    )?;
    Ok(tokio_rustls::TlsAcceptor::from(config))
}

fn server_config(
    certificate: &[u8],
    key: &[u8],
    client_ca: &[u8],
    allow_unauthenticated: bool,
    alpn: Vec<Vec<u8>>,
    tls13_only: bool,
) -> Result<Arc<ServerConfig>> {
    let certificates = parse_cert_chain(certificate)?;
    let key = PrivateKeyDer::from_pem_slice(key).map_err(|_| invalid())?;
    let roots = parse_root_cert_store(client_ca)?;
    let provider = ring_crypto_provider();
    let mut builder =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone());
    if allow_unauthenticated {
        builder = builder.allow_unauthenticated();
    }
    let verifier = builder.build().map_err(|_| invalid())?;
    let cfg_builder = ServerConfig::builder_with_provider(provider);
    let cfg_builder = if tls13_only {
        cfg_builder
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| invalid())?
    } else {
        cfg_builder
            .with_safe_default_protocol_versions()
            .map_err(|_| invalid())?
    };
    let mut config = cfg_builder
        .with_client_cert_verifier(verifier)
        .with_single_cert(certificates, key)
        .map_err(|_| invalid())?;
    config.alpn_protocols = alpn;
    Ok(Arc::new(config))
}

/// Build a [`ClientTlsConfig`] from PEM-encoded CA bundle, client certificate chain, and private key.
pub fn client(server_ca: &[u8], certificate: &[u8], key: &[u8]) -> Result<ClientTlsConfig> {
    let roots = Arc::new(parse_root_cert_store(server_ca)?);
    let cert_chain = parse_cert_chain(certificate)?;
    let private_key = PrivateKeyDer::from_pem_slice(key).map_err(|_| invalid())?;
    let provider = ring_crypto_provider();

    let rpc_config = mtls_client_config(
        provider.clone(),
        roots.clone(),
        cert_chain.clone(),
        private_key.clone_key(),
        vec![ALPN_GJRPC01.to_vec()],
        true,
    )?;
    let http_config = mtls_client_config(
        provider,
        roots,
        cert_chain,
        private_key,
        vec![ALPN_HTTP11.to_vec()],
        false,
    )?;

    Ok(ClientTlsConfig {
        rpc_config,
        http_config,
    })
}

fn mtls_client_config(
    provider: Arc<CryptoProvider>,
    roots: Arc<RootCertStore>,
    cert_chain: Vec<CertificateDer<'static>>,
    private_key: PrivateKeyDer<'static>,
    alpn: Vec<Vec<u8>>,
    tls13_only: bool,
) -> Result<Arc<ClientConfig>> {
    let builder = ClientConfig::builder_with_provider(provider);
    let builder = if tls13_only {
        builder
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| invalid())?
    } else {
        builder
            .with_safe_default_protocol_versions()
            .map_err(|_| invalid())?
    };
    let mut cfg = builder
        .with_root_certificates(roots)
        .with_client_auth_cert(cert_chain, private_key)
        .map_err(|_| invalid())?;
    cfg.alpn_protocols = alpn;
    Ok(Arc::new(cfg))
}

fn http11_client_config(roots: RootCertStore) -> Result<Arc<ClientConfig>> {
    let mut cfg = ClientConfig::builder_with_provider(ring_crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|_| Error::InvalidArgument("failed to initialize HTTPS TLS client config".into()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![ALPN_HTTP11.to_vec()];
    Ok(Arc::new(cfg))
}

/// Build an HTTP/1.1 `rustls::ClientConfig` trusting Mozilla WebPKI root certificates (no client cert).
pub fn client_tls_webpki() -> Result<Arc<ClientConfig>> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    http11_client_config(roots)
}

/// Build an HTTP/1.1 `rustls::ClientConfig` trusting Mozilla WebPKI root certificates plus the
/// caller-supplied PEM CA bundle `ca_pem` (additive, never replacing default roots; no client cert).
pub fn client_tls_webpki_with_extra_ca(ca_pem: &[u8]) -> Result<Arc<ClientConfig>> {
    let mut roots = parse_root_cert_store(ca_pem)?;
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    http11_client_config(roots)
}

/// Build an HTTP/1.1 `rustls::ClientConfig` trusting only the PEM CA bundle `ca_pem` (no client cert).
pub fn client_tls_ca(ca_pem: &[u8]) -> Result<Arc<ClientConfig>> {
    http11_client_config(parse_root_cert_store(ca_pem)?)
}

/// Build an HTTP/1.1 `rustls::ClientConfig` using a custom `ServerCertVerifier` (no client cert).
pub fn client_tls_with(verifier: Arc<dyn ServerCertVerifier>) -> Result<Arc<ClientConfig>> {
    let mut cfg = ClientConfig::builder_with_provider(ring_crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|_| {
            Error::InvalidArgument("failed to initialize custom TLS client config".into())
        })?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![ALPN_HTTP11.to_vec()];
    Ok(Arc::new(cfg))
}

/// PEM diagnostics for callers validating local TLS configuration.
#[derive(Debug)]
pub enum CertChainError {
    Empty,
    Malformed(rustls::pki_types::pem::Error),
}

// Keep peer-facing TLS failures generic while local configuration can report the cause.
impl From<CertChainError> for Error {
    fn from(_: CertChainError) -> Self {
        invalid()
    }
}

/// Parse a non-empty PEM certificate chain into owned `CertificateDer` entries.
pub fn parse_cert_chain(
    pem: &[u8],
) -> std::result::Result<Vec<CertificateDer<'static>>, CertChainError> {
    let certs = CertificateDer::pem_slice_iter(pem)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(CertChainError::Malformed)?;
    if certs.is_empty() {
        return Err(CertChainError::Empty);
    }
    Ok(certs)
}

/// Parse a non-empty PEM CA bundle into a `rustls::RootCertStore`.
pub fn parse_root_cert_store(pem: &[u8]) -> Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    let mut count = 0usize;
    for ca in CertificateDer::pem_slice_iter(pem) {
        roots
            .add(ca.map_err(|_| invalid())?)
            .map_err(|_| invalid())?;
        count += 1;
    }
    if count == 0 {
        return Err(invalid());
    }
    Ok(roots)
}

/// Parse a DNS host or IP literal (including bracketed IPv6 `[::1]`) into a TLS [`ServerName`].
pub fn parse_server_name(host: &str) -> Result<ServerName<'static>> {
    let trimmed = host
        .trim()
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(host.trim());
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(ServerName::IpAddress(ip.into()));
    }
    ServerName::try_from(trimmed.to_owned())
        .map_err(|_| Error::InvalidArgument("invalid TLS server name".into()))
}

/// Derive the 16-byte BLAKE3 writer identity fingerprint from a DER-encoded leaf certificate.
pub fn writer_id(certificate_der: &[u8]) -> [u8; 16] {
    let hash = blake3::hash(certificate_der);
    let mut out = [0u8; 16];
    out.copy_from_slice(&hash.as_bytes()[..16]);
    out
}

/// Derive the writer identity from the leaf certificate presented to a block owner.
pub fn peer_writer_identity(client_certificate_pem: &[u8]) -> Result<[u8; 16]> {
    let certificate =
        CertificateDer::from_pem_slice(client_certificate_pem).map_err(|_| invalid())?;
    Ok(writer_id(certificate.as_ref()))
}

/// Cryptographically verify that `cert_pem` is a valid client certificate chain signed by
/// `ca_pem` and within its validity period at `now_unix_secs` using the same
/// [`WebPkiClientVerifier`] enforced during mTLS handshakes.
pub fn verify_client_cert_chain(ca_pem: &[u8], cert_pem: &[u8], now_unix_secs: u64) -> Result<()> {
    verify_client_chain(parse_root_cert_store(ca_pem)?, cert_pem, now_unix_secs)
}

/// Verify a client chain using only the first CA certificate, whose fingerprint must match the pin.
pub fn verify_pinned_client_cert_chain(
    ca_pem: &[u8],
    expected_ca_pin: &[u8; 32],
    cert_pem: &[u8],
    now_unix_secs: u64,
) -> Result<()> {
    let anchor = CertificateDer::from_pem_slice(ca_pem).map_err(|_| invalid())?;
    if !model::crypto::ct_eq_32(&crate::cert_sha256_pin(anchor.as_ref()), expected_ca_pin) {
        return Err(Error::InvalidArgument(
            "committed CA certificate does not match the active cluster CA".into(),
        ));
    }
    let mut roots = RootCertStore::empty();
    roots.add(anchor).map_err(|_| invalid())?;
    verify_client_chain(roots, cert_pem, now_unix_secs)
}

fn verify_client_chain(roots: RootCertStore, cert_pem: &[u8], now_unix_secs: u64) -> Result<()> {
    let certs = parse_cert_chain(cert_pem)?;
    let (leaf, intermediates) = certs.split_first().ok_or_else(invalid)?;
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), ring_crypto_provider())
            .build()
            .map_err(|_| invalid())?;
    verifier
        .verify_client_cert(
            leaf,
            intermediates,
            UnixTime::since_unix_epoch(Duration::from_secs(now_unix_secs)),
        )
        .map_err(|err| {
            Error::InvalidArgument(format!("certificate chain verification failed: {err}").into())
        })?;
    Ok(())
}

/// Verify that a PKCS#8 DER private key cryptographically matches the leaf certificate in `cert_pem`.
pub fn verify_cert_matches_pkcs8_key(cert_pem: &[u8], key_pkcs8_der: &[u8]) -> Result<()> {
    let certs = parse_cert_chain(cert_pem)?;
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pkcs8_der.to_vec()));
    let certified =
        CertifiedKey::from_der(certs, key, &ring_crypto_provider()).map_err(|_| invalid())?;
    certified.keys_match().map_err(|_| {
        Error::InvalidArgument("private key does not match certificate public key".into())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_server_name_handles_dns_ipv4_and_bracketed_ipv6() {
        assert!(matches!(
            parse_server_name("controller.gamja.local").unwrap(),
            ServerName::DnsName(_)
        ));
        assert!(matches!(
            parse_server_name("127.0.0.1").unwrap(),
            ServerName::IpAddress(_)
        ));
        assert!(matches!(
            parse_server_name("[::1]").unwrap(),
            ServerName::IpAddress(_)
        ));
        assert!(matches!(
            parse_server_name("::1").unwrap(),
            ServerName::IpAddress(_)
        ));
        assert!(matches!(
            parse_server_name(""),
            Err(Error::InvalidArgument(_))
        ));
    }

    #[test]
    fn root_cert_store_and_ca_https_client_reject_empty_and_malformed_pem() {
        assert!(matches!(
            parse_root_cert_store(b""),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(client_tls_ca(b""), Err(Error::InvalidArgument(_))));
        let bad_pem = b"-----BEGIN CERTIFICATE-----\nnot-base64!!\n-----END CERTIFICATE-----\n";
        assert!(matches!(
            client_tls_ca(bad_pem),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            client_tls_webpki_with_extra_ca(b""),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            client_tls_webpki_with_extra_ca(bad_pem),
            Err(Error::InvalidArgument(_))
        ));
        assert!(client_tls_webpki().is_ok());
    }

    fn drive_tls_handshake(
        client: &mut rustls::ClientConnection,
        server: &mut rustls::ServerConnection,
    ) -> std::result::Result<(), rustls::Error> {
        let mut c2s = Vec::new();
        let mut s2c = Vec::new();
        for _ in 0..32 {
            c2s.clear();
            let _ = client.write_tls(&mut c2s);
            if !c2s.is_empty() {
                let mut cursor = std::io::Cursor::new(&c2s);
                let _ = server.read_tls(&mut cursor);
                server.process_new_packets()?;
            }
            s2c.clear();
            let _ = server.write_tls(&mut s2c);
            if !s2c.is_empty() {
                let mut cursor = std::io::Cursor::new(&s2c);
                let _ = client.read_tls(&mut cursor);
                client.process_new_packets()?;
            }
            if !client.is_handshaking() && !server.is_handshaking() {
                return Ok(());
            }
        }
        panic!("TLS handshake did not converge within 32 rounds");
    }

    fn build_client_config(
        server_ca: &[u8],
        client_cert_key: Option<(&[u8], &[u8])>,
        alpn: Vec<Vec<u8>>,
    ) -> Arc<ClientConfig> {
        let roots = Arc::new(parse_root_cert_store(server_ca).unwrap());
        let provider = ring_crypto_provider();
        let builder = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots);
        let mut cfg = match client_cert_key {
            Some((cert, key)) => builder
                .with_client_auth_cert(
                    parse_cert_chain(cert).unwrap(),
                    PrivateKeyDer::from_pem_slice(key).unwrap(),
                )
                .unwrap(),
            None => builder.with_no_client_auth(),
        };
        cfg.alpn_protocols = alpn;
        Arc::new(cfg)
    }

    #[test]
    fn server_http_mtls_negotiates_h2_and_http11_and_enforces_client_auth() {
        use crate::{
            CaAuthority, LEAF_CERT_TTL_SECS, LeafCertSpec, PeerRole, generate_keypair_and_pop,
            now_secs,
        };

        let now = now_secs();
        let (_, ca) = CaAuthority::generate("cluster-h2-test", now).unwrap();
        let (_, rogue_ca) = CaAuthority::generate("cluster-rogue", now).unwrap();

        let srv_kp = generate_keypair_and_pop(|pk| pk.to_vec()).unwrap();
        let srv_dns = ["gamja-gw-s3.gamja.svc.cluster.local".to_owned()];
        let srv_leaf = ca
            .sign_leaf(&LeafCertSpec {
                serial: 2,
                role: PeerRole::GatewayS3,
                node_id: "gw-s3-0",
                dns_names: &srv_dns,
                ip_addrs: &[],
                pubkey_sec1: &srv_kp.pubkey_sec1,
                ttl_secs: LEAF_CERT_TTL_SECS,
                now_unix_secs: now,
            })
            .unwrap();

        let edge_kp = generate_keypair_and_pop(|pk| pk.to_vec()).unwrap();
        let edge_leaf = ca
            .sign_leaf(&LeafCertSpec {
                serial: 3,
                role: PeerRole::Edge,
                node_id: "edge-0",
                dns_names: &[],
                ip_addrs: &[],
                pubkey_sec1: &edge_kp.pubkey_sec1,
                ttl_secs: LEAF_CERT_TTL_SECS,
                now_unix_secs: now,
            })
            .unwrap();

        let rogue_kp = generate_keypair_and_pop(|pk| pk.to_vec()).unwrap();
        let rogue_leaf = rogue_ca
            .sign_leaf(&LeafCertSpec {
                serial: 4,
                role: PeerRole::Edge,
                node_id: "rogue-0",
                dns_names: &[],
                ip_addrs: &[],
                pubkey_sec1: &rogue_kp.pubkey_sec1,
                ttl_secs: LEAF_CERT_TTL_SECS,
                now_unix_secs: now,
            })
            .unwrap();

        // Both TlsAcceptor wrapper and underlying ServerConfig build cleanly.
        assert!(
            server_http_mtls(
                srv_leaf.cert_pem.as_bytes(),
                srv_kp.key_pem.as_bytes(),
                ca.cert_pem().as_bytes(),
            )
            .is_ok()
        );
        let srv_cfg = server_http_mtls_config(
            srv_leaf.cert_pem.as_bytes(),
            srv_kp.key_pem.as_bytes(),
            ca.cert_pem().as_bytes(),
        )
        .unwrap();
        assert_eq!(
            srv_cfg.alpn_protocols,
            vec![ALPN_H2.to_vec(), ALPN_HTTP11.to_vec()]
        );

        // 1. Client offering ["h2", "http/1.1"] with valid cluster CA cert negotiates h2.
        let h2_client_cfg = build_client_config(
            ca.cert_pem().as_bytes(),
            Some((edge_leaf.cert_pem.as_bytes(), edge_kp.key_pem.as_bytes())),
            vec![ALPN_H2.to_vec(), ALPN_HTTP11.to_vec()],
        );
        let mut client = rustls::ClientConnection::new(
            h2_client_cfg,
            parse_server_name("gamja-gw-s3.gamja.svc.cluster.local").unwrap(),
        )
        .unwrap();
        let mut server = rustls::ServerConnection::new(srv_cfg.clone()).unwrap();
        drive_tls_handshake(&mut client, &mut server).unwrap();
        assert_eq!(server.alpn_protocol(), Some(ALPN_H2));
        assert_eq!(client.alpn_protocol(), Some(ALPN_H2));

        // 2. Client offering only ["http/1.1"] with valid cluster CA cert negotiates http/1.1.
        let h1_client_cfg = build_client_config(
            ca.cert_pem().as_bytes(),
            Some((edge_leaf.cert_pem.as_bytes(), edge_kp.key_pem.as_bytes())),
            vec![ALPN_HTTP11.to_vec()],
        );
        let mut client = rustls::ClientConnection::new(
            h1_client_cfg,
            parse_server_name("gamja-gw-s3.gamja.svc.cluster.local").unwrap(),
        )
        .unwrap();
        let mut server = rustls::ServerConnection::new(srv_cfg.clone()).unwrap();
        drive_tls_handshake(&mut client, &mut server).unwrap();
        assert_eq!(server.alpn_protocol(), Some(ALPN_HTTP11));
        assert_eq!(client.alpn_protocol(), Some(ALPN_HTTP11));

        // 3. Unauthenticated client (no client certificate) is rejected fail-closed.
        let no_auth_cfg = build_client_config(
            ca.cert_pem().as_bytes(),
            None,
            vec![ALPN_H2.to_vec(), ALPN_HTTP11.to_vec()],
        );
        let mut client = rustls::ClientConnection::new(
            no_auth_cfg,
            parse_server_name("gamja-gw-s3.gamja.svc.cluster.local").unwrap(),
        )
        .unwrap();
        let mut server = rustls::ServerConnection::new(srv_cfg.clone()).unwrap();
        assert!(drive_tls_handshake(&mut client, &mut server).is_err());

        // 4. Client presenting a certificate from an untrusted CA is rejected fail-closed.
        let rogue_cfg = build_client_config(
            ca.cert_pem().as_bytes(),
            Some((rogue_leaf.cert_pem.as_bytes(), rogue_kp.key_pem.as_bytes())),
            vec![ALPN_H2.to_vec()],
        );
        let mut client = rustls::ClientConnection::new(
            rogue_cfg,
            parse_server_name("gamja-gw-s3.gamja.svc.cluster.local").unwrap(),
        )
        .unwrap();
        let mut server = rustls::ServerConnection::new(srv_cfg).unwrap();
        assert!(drive_tls_handshake(&mut client, &mut server).is_err());

        // 5. The RPC listener still negotiates GJRPC01.
        assert_eq!(ALPN_GJRPC01, b"gamja-gjrpc01");
        let rpc_cfg = server_with_client_auth(
            srv_leaf.cert_pem.as_bytes(),
            srv_kp.key_pem.as_bytes(),
            ca.cert_pem().as_bytes(),
            false,
        )
        .unwrap();
        assert_eq!(rpc_cfg.config().alpn_protocols, vec![ALPN_GJRPC01.to_vec()]);
    }

    #[test]
    fn server_tls_config_validates_inputs_and_negotiates_alpn() {
        use crate::{
            CaAuthority, LEAF_CERT_TTL_SECS, LeafCertSpec, PeerRole, generate_keypair_and_pop,
            now_secs,
        };

        let now = now_secs();
        let (_, ca) = CaAuthority::generate("cluster-server-tls", now).unwrap();
        let kp1 = generate_keypair_and_pop(|pk| pk.to_vec()).unwrap();
        let kp2 = generate_keypair_and_pop(|pk| pk.to_vec()).unwrap();
        let dns = ["kv.gamja.local".to_owned()];
        let leaf = ca
            .sign_leaf(&LeafCertSpec {
                serial: 2,
                role: PeerRole::GatewayKvstore,
                node_id: "kv-0",
                dns_names: &dns,
                ip_addrs: &[],
                pubkey_sec1: &kp1.pubkey_sec1,
                ttl_secs: LEAF_CERT_TTL_SECS,
                now_unix_secs: now,
            })
            .unwrap();

        // Rejects empty cert, malformed cert, malformed key, and key mismatch.
        assert!(server_tls(b"", kp1.key_pem.as_bytes()).is_err());
        assert!(
            server_tls(
                b"-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n",
                kp1.key_pem.as_bytes(),
            )
            .is_err()
        );
        assert!(server_tls(leaf.cert_pem.as_bytes(), b"not-a-key").is_err());
        assert!(server_tls(leaf.cert_pem.as_bytes(), kp2.key_pem.as_bytes()).is_err());

        // Valid pair negotiates requested ALPN and completes handshake without client auth.
        assert!(server_tls(leaf.cert_pem.as_bytes(), kp1.key_pem.as_bytes()).is_ok());
        let srv_cfg = server_tls_config(
            leaf.cert_pem.as_bytes(),
            kp1.key_pem.as_bytes(),
            vec![b"postgresql".to_vec()],
        )
        .unwrap();
        let cli_cfg =
            build_client_config(ca.cert_pem().as_bytes(), None, vec![b"postgresql".to_vec()]);
        let mut client =
            rustls::ClientConnection::new(cli_cfg, parse_server_name("kv.gamja.local").unwrap())
                .unwrap();
        let mut server = rustls::ServerConnection::new(srv_cfg).unwrap();
        drive_tls_handshake(&mut client, &mut server).unwrap();
        assert_eq!(server.alpn_protocol(), Some(b"postgresql".as_slice()));
    }
}
