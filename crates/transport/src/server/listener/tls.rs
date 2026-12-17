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
            Ok(identity) => Some(PeerConnection { identity }),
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

