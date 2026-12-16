use crate::{
    CaAuthority, LEAF_CERT_TTL_SECS, LeafCertIdentity, LeafCertSpec, PeerRole,
    extract_leaf_cert_identity, generate_keypair_and_pop, now_secs,
};
use model::Result;
use std::sync::{
    OnceLock,
    atomic::{AtomicU64, Ordering},
};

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
