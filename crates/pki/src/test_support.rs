use crate::{
    CaAuthority, LEAF_CERT_TTL_SECS, LeafCertIdentity, LeafCertSpec, PeerRole,
    extract_leaf_cert_identity, generate_keypair_and_pop, now_secs,
};
use model::Result;
use std::{
    net::{IpAddr, Ipv4Addr},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
};
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

/// Leaf certificate and private key in PEM format alongside the issuing CA certificate.
pub struct TestCertBundle {
    pub ca: Vec<u8>,
    pub cert: Vec<u8>,
    pub key: Zeroizing<Vec<u8>>,
}

/// Sign one real X.509v3 leaf certificate on `ca` with explicit SANs, returning
/// `(cert_pem, key_pem, fingerprint)`.
pub fn sign_test_leaf(
    ca: &CaAuthority,
    serial: u64,
    role: PeerRole,
    node_id: &str,
    dns_names: &[String],
    ip_addrs: &[IpAddr],
    now_unix_secs: u64,
) -> Result<(String, Zeroizing<String>, [u8; 16])> {
    let kp = generate_keypair_and_pop(|pk| pk.to_vec())?;
    let signed = ca.sign_leaf(&LeafCertSpec {
        serial,
        role,
        node_id,
        dns_names,
        ip_addrs,
        pubkey_sec1: &kp.pubkey_sec1,
        ttl_secs: LEAF_CERT_TTL_SECS,
        now_unix_secs,
    })?;
    Ok((signed.cert_pem, kp.key_pem, signed.fingerprint))
}

/// Self-contained test CA issuing localhost/127.0.0.1 (or custom-SAN) mTLS leaf certificates.
pub struct TestPki {
    ca: CaAuthority,
    ca_pem: String,
    now_unix_secs: u64,
    next_serial: AtomicU64,
}

impl TestPki {
    pub fn generate(cluster: &str) -> Result<Self> {
        let now_unix_secs = now_secs();
        let (mat, ca) = CaAuthority::generate(cluster, now_unix_secs)?;
        Ok(Self {
            ca,
            ca_pem: mat.cert_pem,
            now_unix_secs,
            next_serial: AtomicU64::new(10),
        })
    }

    pub fn ca(&self) -> &CaAuthority {
        &self.ca
    }

    pub fn ca_pem(&self) -> &str {
        &self.ca_pem
    }

    pub fn ca_bytes(&self) -> &[u8] {
        self.ca_pem.as_bytes()
    }

    /// Issue a leaf certificate with explicit DNS/IP SANs, returning `(cert_pem, key_pem)`.
    pub fn issue_with_sans(
        &self,
        role: PeerRole,
        node_id: &str,
        dns_names: &[&str],
        ip_addrs: &[IpAddr],
    ) -> Result<(String, String)> {
        let dns: Vec<String> = dns_names.iter().map(|s| (*s).to_owned()).collect();
        let serial = self.next_serial.fetch_add(1, Ordering::Relaxed);
        let (cert, key, _) = sign_test_leaf(
            &self.ca,
            serial,
            role,
            node_id,
            &dns,
            ip_addrs,
            self.now_unix_secs,
        )?;
        Ok((cert, key.to_string()))
    }

    /// Issue a leaf certificate with explicit DNS/IP SANs, returning `(cert_pem_bytes, key_pem_bytes)`.
    pub fn issue_bytes_with_sans(
        &self,
        role: PeerRole,
        node_id: &str,
        dns_names: &[&str],
        ip_addrs: &[IpAddr],
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        let (cert, key) = self.issue_with_sans(role, node_id, dns_names, ip_addrs)?;
        Ok((cert.into_bytes(), key.into_bytes()))
    }

    /// Issue a leaf certificate with default `localhost` / `127.0.0.1` SANs.
    pub fn issue(&self, role: PeerRole, node_id: &str) -> Result<(String, String)> {
        self.issue_with_sans(
            role,
            node_id,
            &["localhost"],
            &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        )
    }

    /// Issue a leaf certificate with default `localhost` / `127.0.0.1` SANs as PEM byte vectors.
    pub fn issue_bytes(&self, role: PeerRole, node_id: &str) -> Result<(Vec<u8>, Vec<u8>)> {
        let (cert, key) = self.issue(role, node_id)?;
        Ok((cert.into_bytes(), key.into_bytes()))
    }

    /// Issue a leaf certificate with default `localhost` / `127.0.0.1` SANs as a [`TestCertBundle`].
    pub fn issue_bundle(&self, role: PeerRole, node_id: &str) -> Result<TestCertBundle> {
        let (cert, key) = self.issue_bytes(role, node_id)?;
        Ok(TestCertBundle {
            ca: self.ca_bytes().to_vec(),
            cert,
            key: Zeroizing::new(key),
        })
    }

    /// Issue a leaf and build [`crate::tls::ClusterHttpTls`] (server + client configs) against this CA.
    pub fn cluster_http_tls(
        &self,
        role: PeerRole,
        node_id: &str,
    ) -> Result<crate::tls::ClusterHttpTls> {
        let (cert, key) = self.issue(role, node_id)?;
        crate::tls::cluster_http_mtls(cert.as_bytes(), key.as_bytes(), self.ca_bytes())
    }

    /// Build a client [`TlsConnector`] for `cert_pem`/`key_pem` verified against this CA with custom ALPN.
    pub fn client_connector_with_alpn(
        &self,
        cert_pem: &[u8],
        key_pem: &[u8],
        alpn: &[&[u8]],
    ) -> Result<TlsConnector> {
        let base = crate::tls::client(self.ca_bytes(), cert_pem, key_pem)?;
        let mut cfg = (*base.http_config).clone();
        cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        Ok(TlsConnector::from(Arc::new(cfg)))
    }
}

/// Pre-issued test CA with an `Agent` server leaf and one gateway/client leaf.
pub struct TestMtls {
    pki: TestPki,
    pub ca: Vec<u8>,
    pub srv_cert: Vec<u8>,
    pub srv_key: Vec<u8>,
    pub cli_cert: Vec<u8>,
    pub cli_key: Vec<u8>,
}

impl TestMtls {
    pub fn new(cluster: &str, client_role: PeerRole, client_node_id: &str) -> Result<Self> {
        let pki = TestPki::generate(cluster)?;
        let (srv_cert, srv_key) = pki.issue_bytes(PeerRole::Agent, "agent-1")?;
        let (cli_cert, cli_key) = pki.issue_bytes(client_role, client_node_id)?;
        let ca = pki.ca_bytes().to_vec();
        Ok(Self {
            pki,
            ca,
            srv_cert,
            srv_key,
            cli_cert,
            cli_key,
        })
    }

    pub fn pki(&self) -> &TestPki {
        &self.pki
    }

    pub fn issue_bytes(&self, role: PeerRole, node_id: &str) -> Result<(Vec<u8>, Vec<u8>)> {
        self.pki.issue_bytes(role, node_id)
    }
}

/// Start synthetic test peer serials well above sequential CA serials (`1, 2, ...`) so
/// offline-signed test peers never collide with records stored in `ISSUED_CERTS_TABLE`.
static TEST_SERIAL: AtomicU64 = AtomicU64::new(100_000);

fn shared_test_ca() -> Result<&'static CaAuthority> {
    static CA: OnceLock<CaAuthority> = OnceLock::new();
    if let Some(ca) = CA.get() {
        return Ok(ca);
    }
    let (_, ca) = CaAuthority::generate("gamja-test-ca", now_secs())?;
    Ok(CA.get_or_init(|| ca))
}

fn shared_test_pubkey() -> Result<&'static [u8]> {
    static PUBKEY: OnceLock<Vec<u8>> = OnceLock::new();
    if let Some(pk) = PUBKEY.get() {
        return Ok(pk.as_slice());
    }
    let kp = generate_keypair_and_pop(|pk| pk.to_vec())?;
    Ok(PUBKEY.get_or_init(|| kp.pubkey_sec1).as_slice())
}

/// Sign a real X.509v3 leaf certificate with `ca` (or a shared test CA when `ca` is `None`)
/// and parse its canonical [`LeafCertIdentity`] through [`extract_leaf_cert_identity`].
pub fn peer_identity(
    ca: Option<&CaAuthority>,
    role: PeerRole,
    node_id: &str,
) -> Result<LeafCertIdentity> {
    let authority = match ca {
        Some(ca) => ca,
        None => shared_test_ca()?,
    };
    let serial = TEST_SERIAL.fetch_add(1, Ordering::Relaxed);
    let signed = authority.sign_leaf(&LeafCertSpec {
        serial,
        role,
        node_id,
        dns_names: &[],
        ip_addrs: &[],
        pubkey_sec1: shared_test_pubkey()?,
        ttl_secs: LEAF_CERT_TTL_SECS,
        now_unix_secs: now_secs(),
    })?;
    extract_leaf_cert_identity(&signed.cert_der)
}
