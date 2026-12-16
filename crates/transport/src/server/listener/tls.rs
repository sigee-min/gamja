use super::super::{PeerConnection, ServerState, dispatch::serve_http_connection};
use crate::{http_server::wait_for_shutdown_signal, rpc::tcp_mux};
use arc_swap::ArcSwap;
use model::Result;
use pki::extract_leaf_cert_identity;
use std::{net::SocketAddr, sync::Arc};
use tokio::sync::watch;

pub(super) fn reload_tls(
    slot: &ArcSwap<tokio_rustls::TlsAcceptor>,
    allow_unauthenticated_client: bool,
    certificate_pem: &[u8],
    key_pem: &[u8],
    client_ca_pem: &[u8],
) -> Result<()> {
    let next = pki::tls::server_with_client_auth(
        certificate_pem,
        key_pem,
        client_ca_pem,
        allow_unauthenticated_client,
    )?;
    slot.store(Arc::new(next));
    Ok(())
}

pub(super) async fn accept_tls_connection(
    stream: tokio::net::TcpStream,
    peer_addr: SocketAddr,
    tls: tokio_rustls::TlsAcceptor,
    state: Arc<ServerState>,
    is_http_controller: bool,
    allow_unauthenticated_client: bool,
    mut stopping: watch::Receiver<bool>,
) {
    if *stopping.borrow() {
        return;
    }
    let timeout = state.config.request_timeout;
    let stream = tokio::select! {
        biased;
        _ = wait_for_shutdown_signal(&mut stopping) => return,
        res = tokio::time::timeout(timeout, tls.accept(stream)) => match res {
            Ok(Ok(stream)) => stream,
            _ => return,
        }
    };
    let peer = match stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|chain| chain.first())
    {
        Some(cert) => match extract_leaf_cert_identity(cert.as_ref()) {
            Ok(identity) => Some(PeerConnection {
                fingerprint: identity.principal.fingerprint,
                principal: identity.principal.clone(),
                cert_identity: Some(identity),
            }),
            Err(_) if !allow_unauthenticated_client => None,
            Err(_) => {
                // Missing, malformed, or ambiguous SPIFFE SAN -> drop fail closed.
                return;
            }
        },
        None => None,
    };
    if is_http_controller {
        serve_http_connection(stream, state, peer, Some(peer_addr), stopping).await;
    } else {
        tcp_mux::serve_connection(stream, state, peer, stopping).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pki::{CaAuthority, LeafCertSpec, PeerRole, generate_keypair_and_pop, now_secs};
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn reload_tls_swaps_arcswap_acceptor_and_preserves_existing_on_error() -> Result<()> {
        let now = now_secs();
        let (ca1_mat, ca1) = CaAuthority::generate("tls-reload-1", now)?;
        let kp1 = generate_keypair_and_pop(|_| Vec::new())?;
        let ips = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
        let leaf1 = ca1.sign_leaf(&LeafCertSpec {
            serial: 1,
            role: PeerRole::Agent,
            node_id: "agent-1",
            dns_names: &[],
            ip_addrs: &ips,
            pubkey_sec1: &kp1.pubkey_sec1,
            ttl_secs: 3600,
            now_unix_secs: now,
        })?;

        let (ca2_mat, ca2) = CaAuthority::generate("tls-reload-2", now)?;
        let kp2 = generate_keypair_and_pop(|_| Vec::new())?;
        let leaf2 = ca2.sign_leaf(&LeafCertSpec {
            serial: 2,
            role: PeerRole::Agent,
            node_id: "agent-2",
            dns_names: &[],
            ip_addrs: &ips,
            pubkey_sec1: &kp2.pubkey_sec1,
            ttl_secs: 3600,
            now_unix_secs: now,
        })?;

        let initial = pki::tls::server_with_client_auth(
            leaf1.cert_pem.as_bytes(),
            kp1.key_pem.as_bytes(),
            ca1_mat.cert_pem.as_bytes(),
            false,
        )?;
        let slot = ArcSwap::from_pointee(initial);
        let before = Arc::clone(&*slot.load());

        assert!(reload_tls(&slot, false, b"invalid", b"invalid", b"invalid",).is_err());
        assert!(Arc::ptr_eq(&before, &slot.load()));

        reload_tls(
            &slot,
            false,
            leaf2.cert_pem.as_bytes(),
            kp2.key_pem.as_bytes(),
            ca2_mat.cert_pem.as_bytes(),
        )?;
        assert!(!Arc::ptr_eq(&before, &slot.load()));
        Ok(())
    }
}
