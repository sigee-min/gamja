#![forbid(unsafe_code)]
//! Pingora upstream cluster mTLS derived from the shared `pki` material and policy.
//!
//! The edge stays on Pingora as its streaming data plane. Pingora's rustls connector builds its
//! own `ClientConfig` per connection, so the single authority is the TLS *material and policy*:
//! each [`ClusterTlsSlot`] generation carries one parsed [`pki::tls::ClusterPeerMaterial`]
//! (leaf chain, key, cluster CA list, [`pki::tls::CLUSTER_HTTP_PEER_POLICY`]) that
//! `gateway_kit::http::ClusterHttpClient` also dials with. The edge converts it into Pingora's
//! `CertKey` / CA list once per generation (cached), applies the pki ALPN list and verification
//! policy verbatim, and sets `HttpPeer::group_key = generation` so a rotation starts a new
//! pool group while old pooled connections drain.

use std::sync::Arc;

use arc_swap::ArcSwapOption;
use gateway_kit::http::ClusterTlsSlot;
use model::{Error, Result};
use pingora_core::protocols::tls::CaType;
use pingora_core::upstreams::peer::{ALPN, HttpPeer};
use pingora_core::utils::tls::{CertKey, WrappedX509, parse_x509};
use pki::tls::{ALPN_H2, ALPN_HTTP11, ClusterPeerMaterial, ClusterPeerPolicy};
use rustls::pki_types::CertificateDer;
use tokio_rustls::TlsConnector;

/// Pingora-typed view of one slot generation.
struct PingoraIdentity {
    generation: u64,
    cert_key: Arc<CertKey>,
    ca: Arc<CaType>,
    alpn: ALPN,
    policy: ClusterPeerPolicy,
}

/// Upstream cluster mTLS identity for Pingora peers, following the shared slot.
pub struct UpstreamTls {
    slot: ClusterTlsSlot,
    cached: ArcSwapOption<PingoraIdentity>,
}

impl UpstreamTls {
    /// Follow `slot`; the first conversion happens on the first peer build.
    pub fn new(slot: ClusterTlsSlot) -> Self {
        Self {
            slot,
            cached: ArcSwapOption::empty(),
        }
    }

    /// The shared slot (also used by the raw-TCP front door).
    pub fn slot(&self) -> &ClusterTlsSlot {
        &self.slot
    }

    /// Current slot generation.
    pub fn generation(&self) -> u64 {
        self.slot.load().generation
    }

    /// Build the upstream [`HttpPeer`] for `addr`/`sni` from the current slot generation.
    pub fn peer(&self, addr: std::net::SocketAddr, sni: &str) -> Result<HttpPeer> {
        let id = self.identity()?;
        let mut peer = HttpPeer::new_mtls(addr, sni.to_owned(), Arc::clone(&id.cert_key));
        peer.group_key = id.generation;
        peer.options.alpn = id.alpn.clone();
        peer.options.ca = Some(Arc::clone(&id.ca));
        peer.options.verify_cert = id.policy.verify_cert;
        peer.options.verify_hostname = id.policy.verify_hostname;
        Ok(peer)
    }

    fn identity(&self) -> Result<Arc<PingoraIdentity>> {
        let tls = self.slot.load_full();
        if let Some(cached) = self.cached.load_full()
            && cached.generation == tls.generation
        {
            return Ok(cached);
        }
        let id = Arc::new(convert(&tls.material, tls.generation)?);
        self.cached.store(Some(Arc::clone(&id)));
        Ok(id)
    }
}

fn convert(material: &ClusterPeerMaterial, generation: u64) -> Result<PingoraIdentity> {
    let certs = material
        .cert_chain
        .iter()
        .map(|c| c.as_ref().to_vec())
        .collect();
    let cert_key = CertKey::new(certs, material.key.secret_der().to_vec());
    let ca: Vec<WrappedX509> = material
        .ca
        .iter()
        .map(|c: &CertificateDer<'static>| WrappedX509::new(c.as_ref().to_vec(), parse_x509))
        .collect();
    Ok(PingoraIdentity {
        generation,
        cert_key: Arc::new(cert_key),
        ca: Arc::from(ca),
        alpn: pingora_alpn(material.policy.alpn)?,
        policy: material.policy,
    })
}

/// Map the pki ALPN offer list onto Pingora's ALPN enum (fails closed on anything else).
fn pingora_alpn(list: &[&[u8]]) -> Result<ALPN> {
    match list {
        [a, b] if *a == ALPN_H2 && *b == ALPN_HTTP11 => Ok(ALPN::H2H1),
        [a] if *a == ALPN_H2 => Ok(ALPN::H2),
        [a] if *a == ALPN_HTTP11 => Ok(ALPN::H1),
        _ => Err(Error::InvalidArgument(
            "cluster peer ALPN policy has no Pingora equivalent".into(),
        )),
    }
}

/// Raw-TCP upstream connector (pgwire / kvstore) from the same slot generation: same leaf, CA
/// verifier and SAN check, with the HTTP ALPN offers removed for non-HTTP protocols.
pub fn tcp_upstream_connector(slot: &ClusterTlsSlot) -> TlsConnector {
    let mut cfg = rustls::ClientConfig::clone(slot.load().connector.config());
    cfg.alpn_protocols.clear();
    TlsConnector::from(Arc::new(cfg))
}

