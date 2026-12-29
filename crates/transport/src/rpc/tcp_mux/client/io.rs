//! Wire I/O, TCP/mTLS dialing, reader demux loop, and failure propagation for [`TcpMuxClient`].

use super::{ISOLATED_BACKPRESSURE, ISOLATED_WRITER_CLOSED, InFlightEntry, TcpMuxInner};
use crate::rpc::{
    frame::FrameHeader,
    tcp_mux::{READER_BACKPRESSURE_TIMEOUT, read_frame},
};
use bytes::{Bytes, BytesMut};
use model::{Error, Result};
use rustls::pki_types::ServerName;
use std::{
    net::SocketAddr,
    sync::{Arc, atomic::Ordering},
    time::Duration,
};
use tokio::{io::AsyncRead, net::TcpStream};
use tokio_rustls::{TlsConnector, client::TlsStream};

pub(super) async fn connect_tcp(addr: SocketAddr, timeout: Duration) -> Result<TcpStream> {
    let tcp = tokio::time::timeout(timeout, TcpStream::connect(addr))
        .await
        .map_err(|_| Error::OutcomeUnknown("RPC TCP connect timed out".into()))?
        .map_err(|_| Error::OutcomeUnknown("RPC TCP connect failed".into()))?;
    let _ = streaming::net::configure_low_latency_tcp(&tcp);
    Ok(tcp)
}

pub(super) async fn connect_tls(
    tcp: TcpStream,
    server_name: &str,
    tls_cfg: Arc<rustls::ClientConfig>,
    timeout: Duration,
) -> Result<TlsStream<TcpStream>> {
    let server_name: ServerName<'static> = if let Ok(ip) = server_name.parse::<std::net::IpAddr>() {
        ServerName::IpAddress(ip.into())
    } else {
        ServerName::try_from(server_name.to_owned())
            .map_err(|_| Error::InvalidArgument("invalid RPC TLS server name".into()))?
    };
    let connector = TlsConnector::from(tls_cfg);
    tokio::time::timeout(timeout, connector.connect(server_name, tcp))
        .await
        .map_err(|_| Error::OutcomeUnknown("RPC TCP mTLS handshake timed out".into()))?
        .map_err(|err| {
            // Only a peer-authentication rejection is `Unauthorized`; TLS
            // protocol, decode or negotiation faults are transport failures.
            if crate::http_client::is_tls_peer_rejection(&err) {
                Error::Unauthorized
            } else {
                Error::OutcomeUnknown("RPC TCP mTLS handshake failed".into())
            }
        })
}

pub(super) fn fail_all_in_flight(inner: &TcpMuxInner, reason: &str) {
    inner.closed.store(true, Ordering::Release);
    inner.sched.close();
    let mut drained = Vec::new();
    for shard in &inner.in_flight {
        let mut map = shard.lock();
        drained.extend(map.drain().map(|(_, entry)| entry));
    }
    for entry in drained {
        entry
            .isolated
            .store(ISOLATED_WRITER_CLOSED, Ordering::Release);
        let _ = entry
            .tx
            .try_send(Err(Error::OutcomeUnknown(reason.to_owned().into())));
    }
}

pub(super) async fn run_reader<R: AsyncRead + Unpin>(
    mut reader: R,
    inner: Arc<TcpMuxInner>,
    idle_timeout: Duration,
) {
    let mut read_buf = BytesMut::new();
    loop {
        if inner.closed.load(Ordering::Acquire) {
            break;
        }
        let frame = tokio::select! {
            _ = inner.sched.closed() => break,
            res = read_frame(&mut reader, &mut read_buf, idle_timeout, || false) => res,
        };
        match frame {
            Ok((hdr, payload)) => {
                inner.credit_gate.grant_send_credit(hdr.credit_window);
                if hdr.is_credit() {
                    continue;
                }
                let is_fin = hdr.is_fin();
                let stream_id = hdr.stream_id;
                let entry = {
                    let mut map = inner.shard_for(stream_id).lock();
                    if is_fin {
                        map.remove(&stream_id)
                    } else {
                        map.get(&stream_id).cloned()
                    }
                };
                if let Some(entry) = entry {
                    deliver_client_frame(&inner, stream_id, is_fin, entry, hdr, payload).await;
                }
            }
            Err(err) => {
                fail_all_in_flight(&inner, &err.to_string());
                break;
            }
        }
    }
}

#[inline]
fn remove_if_non_fin(inner: &TcpMuxInner, stream_id: u32, is_fin: bool) {
    if !is_fin {
        inner.shard_for(stream_id).lock().remove(&stream_id);
    }
}

async fn deliver_client_frame(
    inner: &TcpMuxInner,
    stream_id: u32,
    is_fin: bool,
    entry: InFlightEntry,
    hdr: FrameHeader,
    payload: Bytes,
) {
    match entry.tx.try_send(Ok((hdr, payload))) {
        Ok(()) => {}
        Err(mpsc_err) => match mpsc_err {
            tokio::sync::mpsc::error::TrySendError::Closed(_) => {
                remove_if_non_fin(inner, stream_id, is_fin);
            }
            tokio::sync::mpsc::error::TrySendError::Full(item) => {
                let sent =
                    tokio::time::timeout(READER_BACKPRESSURE_TIMEOUT, entry.tx.send(item)).await;
                match sent {
                    Ok(Ok(())) => {}
                    Ok(Err(_)) => {
                        remove_if_non_fin(inner, stream_id, is_fin);
                    }
                    Err(_) => {
                        entry
                            .isolated
                            .store(ISOLATED_BACKPRESSURE, Ordering::Release);
                        remove_if_non_fin(inner, stream_id, is_fin);
                        inner.reset_stream(hdr.qos, hdr.opcode, stream_id);
                    }
                }
            }
        },
    }
}
