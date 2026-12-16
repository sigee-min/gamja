//! Hot-reloadable cluster mTLS acceptor slot and fail-closed API listener dispatch shared by
//! `gateway-kit`-served API gateways (`h2` + `http/1.1` with bounded [`super::Http2Tuning`]).

use super::server::{HttpServerConfig, serve_http, serve_http_mtls};
use arc_swap::{ArcSwap, ArcSwapOption};
use bytes::Bytes;
use http::{Request, Response};
use hyper::body::{Body, Incoming};
use model::{Error, Result, fs::read_bounded};
use pki::tls::ClusterHttpTls;
use std::{future::Future, net::SocketAddr, path::Path, sync::Arc};
use tokio::{net::TcpListener, sync::watch};
use tokio_rustls::{TlsAcceptor, rustls::pki_types::CertificateDer};
use transport::{BootstrapHandle, TlsReloadCallback};

/// Hard cap on TLS PEM certificate or private key file size (`256 KiB`).
pub const MAX_TLS_PEM_BYTES: usize = 256 * 1024;

/// Hot-reloadable cluster mTLS material: the `h2` + `http/1.1` listener acceptor and the
/// matching outbound peer connector, swapped together on every leaf rotation.
pub type ClusterTlsSlot = Arc<ArcSwap<ClusterHttpTls>>;

/// Rotation target that rebuilds the [`ClusterTlsSlot`] whenever `transport` bootstrap renews
/// the gateway's cluster leaf certificate.
#[derive(Clone, Default)]
pub struct ClusterTlsReloader {
    target: Arc<ArcSwapOption<ArcSwap<ClusterHttpTls>>>,
}

impl ClusterTlsReloader {
    /// Create an empty reloader; rotations before [`Self::install`] are picked up by `install`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Bootstrap rotation callback swapping a freshly built acceptor + connector pair.
    pub fn callback(&self) -> TlsReloadCallback {
        let target = Arc::clone(&self.target);
        Arc::new(move |cert_pem, key_pem, ca_pem| {
            let next = pki::tls::cluster_http_mtls(cert_pem, key_pem, ca_pem)?;
            if let Some(slot) = target.load().as_ref() {
                slot.store(Arc::new(next));
            }
            Ok(())
        })
    }

    /// Build the live slot from the bootstrap PKI material, or `None` when the active bootstrap
    /// mode carries no cluster PKI (plaintext listeners then fail closed on non-loopback binds).
    pub fn install(&self, handle: &BootstrapHandle) -> Result<Option<ClusterTlsSlot>> {
        let Some(mat) = handle.pki() else {
            return Ok(None);
        };
        self.install_material(&mat.cert_pem, &mat.key_pem, &mat.ca_pem)
            .map(Some)
    }

    /// Build and publish the live slot from one enrolled leaf generation (PEM bytes).
    pub fn install_material(
        &self,
        cert_pem: &[u8],
        key_pem: &[u8],
        ca_pem: &[u8],
    ) -> Result<ClusterTlsSlot> {
        let tls = pki::tls::cluster_http_mtls(cert_pem, key_pem, ca_pem)?;
        let slot = Arc::new(ArcSwap::from_pointee(tls));
        self.target.store(Some(Arc::clone(&slot)));
        Ok(slot)
    }
}

/// Verified mTLS client identity attached to every request served by [`serve_api_http`] over
/// cluster mTLS (absent on loopback plaintext test listeners). Only the listener inserts it.
#[derive(Clone, Debug)]
pub struct VerifiedPeer(pub pki::PeerPrincipal);

/// The verified mTLS peer principal of a request served by [`serve_api_http`], if any.
pub fn verified_peer(extensions: &http::Extensions) -> Option<&pki::PeerPrincipal> {
    extensions.get::<VerifiedPeer>().map(|p| &p.0)
}

/// Return `true` iff the leaf certificate of a verified peer chain carries `PeerRole::Edge`.
pub fn verified_edge_peer(chain: Option<&[CertificateDer<'_>]>) -> bool {
    pki::peer_principal_from_chain(chain)
        .is_ok_and(|principal| principal.role == pki::PeerRole::Edge)
}

/// Resolved transport security policy for TCP gateways (`pgwire`, `kvstore`).
#[derive(Clone)]
pub enum ListenerTlsAcceptor {
    /// Rotating cluster mTLS behind `gamja-edge` (requires verified `PeerRole::Edge`).
    EdgeMtls(ClusterTlsSlot),
    /// Standard server-side TLS (`rustls` + `ring`) for direct client TLS connections.
    ServerTls(TlsAcceptor),
    /// Explicit loopback-only plaintext for local tests; never a TLS fallback.
    PlaintextLoopback,
}

impl ListenerTlsAcceptor {
    /// Fail-closed resolution for `edge_mtls` mode: requires an enrolled cluster TLS slot.
    pub fn edge_mtls(slot: Option<ClusterTlsSlot>, protocol: &str) -> Result<Self> {
        slot.map(Self::EdgeMtls).ok_or_else(|| {
            Error::InvalidArgument(
                format!("edge_mtls {protocol} requires enrolled cluster TLS").into(),
            )
        })
    }

    /// Fail-closed resolution for `server_tls` mode from bounded PEM files.
    pub fn server_tls_from_files(
        cert_path: Option<&Path>,
        key_path: Option<&Path>,
        protocol: &str,
    ) -> Result<Self> {
        let cert_path = cert_path.ok_or_else(|| {
            Error::InvalidArgument(format!("server_tls {protocol} requires tls.cert_path").into())
        })?;
        let key_path = key_path.ok_or_else(|| {
            Error::InvalidArgument(format!("server_tls {protocol} requires tls.key_path").into())
        })?;
        let cert_pem = read_bounded(cert_path, MAX_TLS_PEM_BYTES)?;
        let key_pem = read_bounded(key_path, MAX_TLS_PEM_BYTES)?;
        Ok(Self::ServerTls(pki::tls::server_tls(&cert_pem, &key_pem)?))
    }

    /// Returns `true` when every accepted connection must complete a TLS handshake.
    pub const fn requires_tls(&self) -> bool {
        !matches!(self, Self::PlaintextLoopback)
    }

    /// Return the current `TlsAcceptor` and whether a verified `PeerRole::Edge` client cert is required.
    pub fn acceptor(&self) -> Option<(TlsAcceptor, bool)> {
        match self {
            Self::EdgeMtls(slot) => Some((slot.load_full().acceptor.clone(), true)),
            Self::ServerTls(acceptor) => Some((acceptor.clone(), false)),
            Self::PlaintextLoopback => None,
        }
    }
}

/// Serve an API gateway listener: cluster mTLS ([`serve_http_mtls`]) with the fail-closed
/// `config.allowed_roles` allowlist when `tls` is present, otherwise plaintext [`serve_http`]
/// that always rejects non-loopback binds (in-process tests only).
pub async fn serve_api_http<H, Fut, B>(
    listener: TcpListener,
    tls: Option<ClusterTlsSlot>,
    config: HttpServerConfig,
    stopping: watch::Receiver<bool>,
    handler: H,
) -> Result<()>
where
    H: Fn(Request<Incoming>, Option<SocketAddr>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Response<B>> + Send + 'static,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    match tls {
        Some(tls) => {
            serve_http_mtls(
                listener,
                tls,
                config,
                stopping,
                move |mut req: Request<Incoming>, principal, peer| {
                    req.extensions_mut().insert(VerifiedPeer(principal));
                    handler(req, Some(peer))
                },
            )
            .await
        }
        None => {
            let config = config.with_require_tls_on_non_loopback(true);
            serve_http(listener, config, stopping, handler).await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::Full;
    use std::time::Duration;

    /// Without cluster mTLS the API listener fails closed on non-loopback binds even when the
    /// caller config opted out of the loopback guard.
    #[tokio::test]
    async fn serve_api_http_without_tls_fails_closed_on_non_loopback() {
        let listener = TcpListener::bind("0.0.0.0:0").await.unwrap();
        let (_tx, rx) = watch::channel(false);
        let cfg = HttpServerConfig::api(4, Duration::from_secs(1), Duration::from_secs(1))
            .with_require_tls_on_non_loopback(false);
        let err = serve_api_http(listener, None, cfg, rx, |_req, _peer| async {
            Response::new(Full::new(Bytes::new()))
        })
        .await
        .unwrap_err();
        assert_eq!(err.kind(), model::ErrorKind::InvalidArgument);
    }

    #[test]
    fn verified_edge_peer_and_listener_tls_policy_fail_closed() {
        let now = pki::now_secs();
        let (_, ca) = pki::CaAuthority::generate("cluster-peer-policy", now).unwrap();
        let issue = |serial: u64, role: pki::PeerRole, node_id: &str| {
            let kp = pki::generate_keypair_and_pop(|pk| pk.to_vec()).unwrap();
            let leaf = ca
                .sign_leaf(&pki::LeafCertSpec {
                    serial,
                    role,
                    node_id,
                    dns_names: &["gw.gamja.local".to_owned()],
                    ip_addrs: &[],
                    pubkey_sec1: &kp.pubkey_sec1,
                    ttl_secs: pki::LEAF_CERT_TTL_SECS,
                    now_unix_secs: now,
                })
                .unwrap();
            (leaf, kp)
        };

        let (edge_leaf, edge_kp) = issue(2, pki::PeerRole::Edge, "edge-0");
        let (agent_leaf, _) = issue(3, pki::PeerRole::Agent, "agent-0");
        let (s3_leaf, s3_kp) = issue(4, pki::PeerRole::GatewayS3, "gw-s3-0");
        let (rdb_leaf, _) = issue(5, pki::PeerRole::GatewayRdb, "gw-rdb-0");
        let edge_der = CertificateDer::from(edge_leaf.cert_der.clone());
        let agent_der = CertificateDer::from(agent_leaf.cert_der.clone());
        let s3_der = CertificateDer::from(s3_leaf.cert_der.clone());
        let rdb_der = CertificateDer::from(rdb_leaf.cert_der.clone());
        let ca_der = pki::parse_cert_chain(ca.cert_pem().as_bytes()).unwrap()[0].clone();

        // Missing, empty, malformed, CA-without-SPIFFE, and non-Edge chains must all be rejected.
        assert!(!verified_edge_peer(None));
        assert!(!verified_edge_peer(Some(&[])));
        assert!(!verified_edge_peer(Some(&[CertificateDer::from(vec![
            0xde, 0xad,
        ])])));
        assert!(!verified_edge_peer(Some(&[ca_der])));
        for non_edge in [&agent_der, &s3_der, &rdb_der] {
            assert!(!verified_edge_peer(Some(std::slice::from_ref(non_edge))));
        }
        // Only the leaf certificate determines peer identity; an Edge cert in intermediate position
        // must not satisfy the leaf check.
        assert!(!verified_edge_peer(Some(&[agent_der, edge_der.clone()])));
        assert!(verified_edge_peer(Some(&[edge_der])));

        // Policy constructors fail closed on missing cluster TLS / cert files / mismatched keys.
        assert!(ListenerTlsAcceptor::edge_mtls(None, "pgwire").is_err());
        let slot = ClusterTlsReloader::new()
            .install_material(
                s3_leaf.cert_pem.as_bytes(),
                s3_kp.key_pem.as_bytes(),
                ca.cert_pem().as_bytes(),
            )
            .unwrap();
        let edge_mode = ListenerTlsAcceptor::edge_mtls(Some(slot), "pgwire").unwrap();
        assert!(edge_mode.requires_tls());
        assert!(matches!(edge_mode.acceptor(), Some((_, true))));

        let dir = tempfile::tempdir().unwrap();
        let cert_path = dir.path().join("srv.crt");
        let key_path = dir.path().join("srv.key");
        let wrong_key_path = dir.path().join("wrong.key");
        let huge_path = dir.path().join("huge.crt");
        model::fs::atomic_write(&cert_path, s3_leaf.cert_pem.as_bytes(), None).unwrap();
        model::fs::atomic_write(&key_path, s3_kp.key_pem.as_bytes(), None).unwrap();
        model::fs::atomic_write(&wrong_key_path, edge_kp.key_pem.as_bytes(), None).unwrap();
        model::fs::atomic_write(&huge_path, &vec![b'a'; MAX_TLS_PEM_BYTES + 1], None).unwrap();

        assert!(
            ListenerTlsAcceptor::server_tls_from_files(None, Some(&key_path), "kvstore").is_err()
        );
        assert!(
            ListenerTlsAcceptor::server_tls_from_files(Some(&cert_path), None, "kvstore").is_err()
        );
        assert!(
            ListenerTlsAcceptor::server_tls_from_files(
                Some(&cert_path),
                Some(&wrong_key_path),
                "kvstore"
            )
            .is_err()
        );
        assert!(
            ListenerTlsAcceptor::server_tls_from_files(
                Some(&huge_path),
                Some(&key_path),
                "kvstore"
            )
            .is_err()
        );
        let server_mode = ListenerTlsAcceptor::server_tls_from_files(
            Some(&cert_path),
            Some(&key_path),
            "kvstore",
        )
        .unwrap();
        assert!(server_mode.requires_tls());
        assert!(matches!(server_mode.acceptor(), Some((_, false))));

        let direct = ListenerTlsAcceptor::PlaintextLoopback;
        assert!(!direct.requires_tls());
        assert!(direct.acceptor().is_none());
    }
}
