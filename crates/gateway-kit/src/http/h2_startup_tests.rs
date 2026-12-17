//! Regression tests verifying HTTP/2 startup deadlines stay active through the complete
//! initial client SETTINGS frame (both plaintext `h2c` and TLS ALPN `h2`) while established
//! HTTP/2 connections remain outside the startup deadline.

use super::{HttpServerConfig, h2::H2_CLIENT_PREFACE, serve_http};
use bytes::Bytes;
use http::Response;
use http_body_util::Full;
use std::{net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
};

const FRAME_SETTINGS: u8 = 0x04;
const FRAME_PING: u8 = 0x06;
const FLAG_ACK: u8 = 0x01;

async fn send_raw_http1_get(addr: SocketAddr) -> String {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut buf))
        .await
        .expect("timed out waiting for HTTP/1.1 response")
        .unwrap();
    String::from_utf8_lossy(&buf).into_owned()
}

fn encode_h2_frame(frame_type: u8, flags: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
    let len = payload.len();
    let mut out = Vec::with_capacity(9 + len);
    out.push(((len >> 16) & 0xff) as u8);
    out.push(((len >> 8) & 0xff) as u8);
    out.push((len & 0xff) as u8);
    out.push(frame_type);
    out.push(flags);
    out.extend_from_slice(&(stream_id & 0x7fff_ffff).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

async fn read_h2_frame<S: tokio::io::AsyncRead + Unpin>(stream: &mut S) -> (u8, u8, u32, Vec<u8>) {
    let mut hdr = [0u8; 9];
    tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut hdr))
        .await
        .expect("timed out reading HTTP/2 frame header")
        .unwrap();
    let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
    let stream_id = u32::from_be_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]) & 0x7fff_ffff;
    let mut payload = vec![0u8; len];
    if len > 0 {
        tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut payload))
            .await
            .expect("timed out reading HTTP/2 frame payload")
            .unwrap();
    }
    (hdr[3], hdr[4], stream_id, payload)
}

/// Plaintext `Auto` path: a client that sends the 24-byte HTTP/2 magic and stalls before
/// sending the initial SETTINGS frame (or mid-way through its header/payload) or sends an
/// invalid initial frame must time out / fail closed and release its accept-loop permit.
#[tokio::test]
async fn stalled_plaintext_h2_after_magic_releases_permit_after_header_timeout() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = watch::channel(false);

    // Strictly 1 permit so each follow-up GET can only succeed once the stalled peer is evicted.
    let cfg = HttpServerConfig::api(1, Duration::from_millis(120), Duration::from_secs(1));
    let server = tokio::spawn(async move {
        serve_http(listener, cfg, stop_rx, |_req, _peer| async {
            Response::new(Full::new(Bytes::from_static(b"ok")))
        })
        .await
        .unwrap();
    });

    // 1. Complete 24-byte magic, then stall with 0 bytes of initial SETTINGS frame.
    let mut stalled_after_magic = TcpStream::connect(addr).await.unwrap();
    stalled_after_magic
        .write_all(H2_CLIENT_PREFACE)
        .await
        .unwrap();
    let resp1 = send_raw_http1_get(addr).await;
    assert!(
        resp1.starts_with("HTTP/1.1 200 OK"),
        "after magic stall: {resp1}"
    );

    // 2. 24-byte magic + partial 9-byte SETTINGS frame header, then stall.
    let mut stalled_mid_hdr = TcpStream::connect(addr).await.unwrap();
    stalled_mid_hdr.write_all(H2_CLIENT_PREFACE).await.unwrap();
    stalled_mid_hdr
        .write_all(&[0, 0, 6, FRAME_SETTINGS])
        .await
        .unwrap();
    let resp2 = send_raw_http1_get(addr).await;
    assert!(
        resp2.starts_with("HTTP/1.1 200 OK"),
        "mid-header stall: {resp2}"
    );

    // 3. 24-byte magic + SETTINGS header declaring 6-byte payload + only 2 payload bytes, then stall.
    let mut stalled_mid_payload = TcpStream::connect(addr).await.unwrap();
    stalled_mid_payload
        .write_all(H2_CLIENT_PREFACE)
        .await
        .unwrap();
    stalled_mid_payload
        .write_all(&[0, 0, 6, FRAME_SETTINGS, 0, 0, 0, 0, 0, 0x00, 0x03])
        .await
        .unwrap();
    let resp3 = send_raw_http1_get(addr).await;
    assert!(
        resp3.starts_with("HTTP/1.1 200 OK"),
        "mid-payload stall: {resp3}"
    );

    // 4. 24-byte magic + invalid initial frame (PING instead of SETTINGS) -> immediate release.
    let mut invalid_frame = TcpStream::connect(addr).await.unwrap();
    invalid_frame.write_all(H2_CLIENT_PREFACE).await.unwrap();
    invalid_frame
        .write_all(&encode_h2_frame(FRAME_PING, 0, 0, &[0u8; 8]))
        .await
        .unwrap();
    let resp4 = send_raw_http1_get(addr).await;
    assert!(
        resp4.starts_with("HTTP/1.1 200 OK"),
        "invalid frame: {resp4}"
    );

    drop((
        stalled_after_magic,
        stalled_mid_hdr,
        stalled_mid_payload,
        invalid_frame,
    ));
    let _ = stop_tx.send(true);
    server.await.unwrap();
}

/// Plaintext `Auto` path: once the client completes both the 24-byte magic and a valid
/// initial SETTINGS frame within `header_timeout`, the established HTTP/2 connection must
/// remain alive well beyond `header_timeout`.
#[tokio::test]
async fn established_plaintext_h2_connection_survives_past_header_timeout() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = watch::channel(false);

    let cfg = HttpServerConfig::api(2, Duration::from_millis(100), Duration::from_secs(1));
    let server = tokio::spawn(async move {
        serve_http(listener, cfg, stop_rx, |_req, _peer| async {
            Response::new(Full::new(Bytes::from_static(b"ok")))
        })
        .await
        .unwrap();
    });

    let mut stream = TcpStream::connect(addr).await.unwrap();
    // Non-empty valid SETTINGS payload: SETTINGS_MAX_CONCURRENT_STREAMS (0x0003) = 64.
    let settings_payload = [0x00, 0x03, 0x00, 0x00, 0x00, 64];
    let mut startup = Vec::new();
    startup.extend_from_slice(H2_CLIENT_PREFACE);
    startup.extend_from_slice(&encode_h2_frame(FRAME_SETTINGS, 0, 0, &settings_payload));
    stream.write_all(&startup).await.unwrap();

    let (mut saw_srv_settings, mut saw_settings_ack) = (false, false);
    for _ in 0..8 {
        let (ftype, flags, sid, _) = read_h2_frame(&mut stream).await;
        if ftype == FRAME_SETTINGS && sid == 0 {
            if (flags & FLAG_ACK) != 0 {
                saw_settings_ack = true;
            } else {
                saw_srv_settings = true;
                stream
                    .write_all(&encode_h2_frame(FRAME_SETTINGS, FLAG_ACK, 0, &[]))
                    .await
                    .unwrap();
            }
        }
        if saw_srv_settings && saw_settings_ack {
            break;
        }
    }
    assert!(
        saw_srv_settings && saw_settings_ack,
        "initial H2 handshake must complete"
    );

    // Sleep well past header_timeout (100ms) and verify the connection still answers PING.
    tokio::time::sleep(Duration::from_millis(250)).await;
    let ping_data = *b"gamjah2!";
    stream
        .write_all(&encode_h2_frame(FRAME_PING, 0, 0, &ping_data))
        .await
        .unwrap();

    let mut saw_ping_ack = false;
    for _ in 0..8 {
        let (ftype, flags, sid, payload) = read_h2_frame(&mut stream).await;
        if ftype == FRAME_PING && (flags & FLAG_ACK) != 0 && sid == 0 && payload == ping_data {
            saw_ping_ack = true;
            break;
        }
    }
    assert!(
        saw_ping_ack,
        "established HTTP/2 connection must survive past header_timeout"
    );

    drop(stream);
    let _ = stop_tx.send(true);
    server.await.unwrap();
}

#[cfg(feature = "http-mtls")]
mod tls_h2_startup_tests {
    use super::*;
    use crate::http::serve_http_mtls;
    use arc_swap::ArcSwap;
    use pki::{PeerRole, test_support::TestPki};
    use rustls::pki_types::ServerName;
    use std::sync::Arc;

    async fn send_mtls(
        pki: &TestPki,
        cert: &str,
        key: &str,
        addr: SocketAddr,
        alpn: &[&[u8]],
        bytes: &[u8],
    ) -> Vec<u8> {
        let conn = pki
            .client_connector_with_alpn(cert.as_bytes(), key.as_bytes(), alpn)
            .unwrap();
        let mut tls_s = conn
            .connect(
                ServerName::try_from("localhost").unwrap(),
                TcpStream::connect(addr).await.unwrap(),
            )
            .await
            .unwrap();
        let _ = tls_s.write_all(bytes).await;
        let mut buf = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), tls_s.read_to_end(&mut buf)).await;
        buf
    }

    fn dual_alpn_tls(pki: &TestPki, srv_cert: &str, srv_key: &str) -> crate::http::ClusterTlsSlot {
        let acceptor =
            pki::tls::cluster_http_mtls(srv_cert.as_bytes(), srv_key.as_bytes(), pki.ca_bytes())
                .unwrap();
        Arc::new(ArcSwap::from_pointee(acceptor))
    }

    /// TLS ALPN `h2` path: a peer that sends the 24-byte HTTP/2 magic and stalls before
    /// completing the initial SETTINGS frame (0 bytes or mid-payload) must time out and
    /// release its accept-loop permit.
    #[tokio::test]
    async fn stalled_tls_h2_after_magic_releases_permit_after_header_timeout() {
        let pki = TestPki::generate("gateway-kit-h2-startup-test").unwrap();
        let (srv_cert, srv_key) = pki.issue(PeerRole::GatewayS3, "gw-s3-1").unwrap();
        let (cli_cert, cli_key) = pki.issue(PeerRole::Edge, "edge-1").unwrap();
        let tls = dual_alpn_tls(&pki, &srv_cert, &srv_key);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop_tx, stop_rx) = watch::channel(false);

        let cfg = HttpServerConfig::api(1, Duration::from_millis(120), Duration::from_secs(1));
        let server = tokio::spawn(async move {
            serve_http_mtls(
                listener,
                tls,
                cfg,
                stop_rx,
                |_req, _principal, _peer| async {
                    Response::new(Full::new(Bytes::from_static(b"ok")))
                },
            )
            .await
            .unwrap();
        });

        let h2_conn = pki
            .client_connector_with_alpn(cli_cert.as_bytes(), cli_key.as_bytes(), &[b"h2"])
            .unwrap();

        // 1. Send 24-byte magic over TLS ALPN `h2`, then stall before SETTINGS.
        let mut stalled_after_magic = h2_conn
            .connect(
                ServerName::try_from("localhost").unwrap(),
                TcpStream::connect(addr).await.unwrap(),
            )
            .await
            .unwrap();
        stalled_after_magic
            .write_all(H2_CLIENT_PREFACE)
            .await
            .unwrap();
        stalled_after_magic.flush().await.unwrap();

        let resp1 = send_mtls(
            &pki,
            &cli_cert,
            &cli_key,
            addr,
            &[b"http/1.1"],
            b"GET /ok HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            String::from_utf8_lossy(&resp1).starts_with("HTTP/1.1 200 OK"),
            "after magic stall over TLS"
        );

        // 2. Send 24-byte magic + SETTINGS header (6-byte payload) + only 2 payload bytes, then stall.
        let mut stalled_mid_settings = h2_conn
            .connect(
                ServerName::try_from("localhost").unwrap(),
                TcpStream::connect(addr).await.unwrap(),
            )
            .await
            .unwrap();
        stalled_mid_settings
            .write_all(H2_CLIENT_PREFACE)
            .await
            .unwrap();
        stalled_mid_settings
            .write_all(&[0, 0, 6, FRAME_SETTINGS, 0, 0, 0, 0, 0, 0x00, 0x03])
            .await
            .unwrap();
        stalled_mid_settings.flush().await.unwrap();

        let resp2 = send_mtls(
            &pki,
            &cli_cert,
            &cli_key,
            addr,
            &[b"http/1.1"],
            b"GET /ok HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            String::from_utf8_lossy(&resp2).starts_with("HTTP/1.1 200 OK"),
            "mid-SETTINGS stall over TLS"
        );

        // 3. Complete valid magic + non-empty SETTINGS over TLS, sleep past header_timeout, and PING.
        let mut live_h2 = h2_conn
            .connect(
                ServerName::try_from("localhost").unwrap(),
                TcpStream::connect(addr).await.unwrap(),
            )
            .await
            .unwrap();
        let settings_payload = [0x00, 0x03, 0x00, 0x00, 0x00, 64];
        let mut startup = Vec::new();
        startup.extend_from_slice(H2_CLIENT_PREFACE);
        startup.extend_from_slice(&encode_h2_frame(FRAME_SETTINGS, 0, 0, &settings_payload));
        live_h2.write_all(&startup).await.unwrap();
        live_h2.flush().await.unwrap();

        let (mut saw_srv_settings, mut saw_settings_ack) = (false, false);
        for _ in 0..8 {
            let (ftype, flags, sid, _) = read_h2_frame(&mut live_h2).await;
            if ftype == FRAME_SETTINGS && sid == 0 {
                if (flags & FLAG_ACK) != 0 {
                    saw_settings_ack = true;
                } else {
                    saw_srv_settings = true;
                    live_h2
                        .write_all(&encode_h2_frame(FRAME_SETTINGS, FLAG_ACK, 0, &[]))
                        .await
                        .unwrap();
                    live_h2.flush().await.unwrap();
                }
            }
            if saw_srv_settings && saw_settings_ack {
                break;
            }
        }
        assert!(
            saw_srv_settings && saw_settings_ack,
            "TLS H2 handshake must complete"
        );

        tokio::time::sleep(Duration::from_millis(250)).await;
        let ping_data = *b"tlsh2ok!";
        live_h2
            .write_all(&encode_h2_frame(FRAME_PING, 0, 0, &ping_data))
            .await
            .unwrap();
        live_h2.flush().await.unwrap();

        let mut saw_ping_ack = false;
        for _ in 0..8 {
            let (ftype, flags, sid, payload) = read_h2_frame(&mut live_h2).await;
            if ftype == FRAME_PING && (flags & FLAG_ACK) != 0 && sid == 0 && payload == ping_data {
                saw_ping_ack = true;
                break;
            }
        }
        assert!(
            saw_ping_ack,
            "established TLS HTTP/2 connection must survive past header_timeout"
        );

        drop((stalled_after_magic, stalled_mid_settings, live_h2));
        let _ = stop_tx.send(true);
        server.await.unwrap();
    }
}
