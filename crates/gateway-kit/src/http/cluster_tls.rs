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
pub(crate) struct VerifiedPeer(pub pki::PeerPrincipal);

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
            let mut config = config;
            config.require_tls_on_non_loopback = true;
            serve_http(listener, config, stopping, handler).await
        }
    }
}
