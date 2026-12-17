use super::*;
use bytes::Bytes;
use http::{Response, StatusCode};
use http_body_util::{BodyExt, Full};
use std::{collections::BTreeMap, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{Notify, watch},
};

const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const FRAME_DATA: u8 = 0x00;
const FRAME_HEADERS: u8 = 0x01;
const FRAME_SETTINGS: u8 = 0x04;
const FRAME_GOAWAY: u8 = 0x07;
const FRAME_WINDOW_UPDATE: u8 = 0x08;
const FLAG_ACK: u8 = 0x01;
const FLAG_END_HEADERS: u8 = 0x04;

const SETTINGS_MAX_CONCURRENT_STREAMS: u16 = 0x03;
const SETTINGS_INITIAL_WINDOW_SIZE: u16 = 0x04;
const SETTINGS_MAX_FRAME_SIZE: u16 = 0x05;
const SETTINGS_MAX_HEADER_LIST_SIZE: u16 = 0x06;
const H2_ERR_FLOW_CONTROL_ERROR: u32 = 0x03;

fn encode_h2_frame(frame_type: u8, flags: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
    let len = payload.len();
    assert!(len <= 0x00ff_ffff);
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

async fn read_h2_frame(stream: &mut TcpStream) -> (u8, u8, u32, Vec<u8>) {
    let mut hdr = [0u8; 9];
    tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut hdr))
        .await
        .unwrap()
        .unwrap();
    let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
    let stream_id = u32::from_be_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]) & 0x7fff_ffff;
    let mut payload = vec![0u8; len];
    if len > 0 {
        tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut payload))
            .await
            .unwrap()
            .unwrap();
    }
    (hdr[3], hdr[4], stream_id, payload)
}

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

/// Finding 1: Stalled plaintext connections (0 bytes or partial HTTP/2 preface) must time out
/// before protocol detection completes and release their accept-loop permit.
#[tokio::test]
async fn stalled_plaintext_auto_connection_releases_permit_after_header_timeout() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = watch::channel(false);

    // Strictly 1 permit so follow-up requests can only succeed once stalled peers time out.
    let cfg = HttpServerConfig::api(1, Duration::from_millis(120), Duration::from_secs(1));
    let server = tokio::spawn(async move {
        serve_http(listener, cfg, stop_rx, |_req, _peer| async {
            Response::new(Full::new(Bytes::from_static(b"ok")))
        })
        .await
        .unwrap();
    });

    let _silent = TcpStream::connect(addr).await.unwrap();
    let resp1 = send_raw_http1_get(addr).await;
    assert!(resp1.starts_with("HTTP/1.1 200 OK"), "got: {resp1}");

    let mut partial = TcpStream::connect(addr).await.unwrap();
    partial.write_all(b"PRI *").await.unwrap();
    let resp2 = send_raw_http1_get(addr).await;
    assert!(resp2.starts_with("HTTP/1.1 200 OK"), "got: {resp2}");

    let _ = stop_tx.send(true);
    server.await.unwrap();
}

/// Finding 3: Preserve Hyper HTTP/1.1 `max_header_size(64 KiB)` for chunked trailers so
/// trailers between 16 KiB and 64 KiB succeed while trailers above 64 KiB are rejected.
#[tokio::test]
async fn http1_chunked_trailers_allow_up_to_64kib_and_reject_above_limit() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = watch::channel(false);

    let cfg = HttpServerConfig::api(16, Duration::from_secs(2), Duration::from_secs(1));
    let server = tokio::spawn(async move {
        serve_http(listener, cfg, stop_rx, |req, _peer| async move {
            match req.into_body().collect().await {
                Ok(collected) => {
                    let count = collected.trailers().map_or(0, |t| t.len());
                    Response::new(Full::new(Bytes::from(format!("trailers={count}"))))
                }
                Err(_) => {
                    let mut resp = Response::new(Full::new(Bytes::from_static(b"bad body")));
                    *resp.status_mut() = StatusCode::BAD_REQUEST;
                    resp
                }
            }
        })
        .await
        .unwrap();
    });

    let send_chunked_with_trailers = |trailer_count: usize, val_len: usize| async move {
        let mut req = String::from(
            "POST /upload HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n4\r\ndata\r\n0\r\n",
        );
        let val = "a".repeat(val_len);
        for i in 0..trailer_count {
            req.push_str(&format!("X-Trailer-{i:02}: {val}\r\n"));
        }
        req.push_str("\r\n");

        let mut stream = TcpStream::connect(addr).await.unwrap();
        let _ = stream.write_all(req.as_bytes()).await;
        let mut resp = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut resp)).await;
        String::from_utf8_lossy(&resp).into_owned()
    };

    // ~24 KiB trailer section (above Hyper's 16 KiB default, below 64 KiB cap): MUST succeed.
    let ok_resp = send_chunked_with_trailers(24, 1_000).await;
    assert!(
        ok_resp.starts_with("HTTP/1.1 200 OK") && ok_resp.contains("trailers=24"),
        "expected 24 KiB chunked trailers to succeed under 64 KiB limit, got: {ok_resp}"
    );

    // ~72 KiB trailer section (above 64 KiB cap): MUST fail.
    let fail_resp = send_chunked_with_trailers(36, 2_000).await;
    assert!(
        !fail_resp.starts_with("HTTP/1.1 200 OK"),
        "expected >64 KiB chunked trailers to be rejected, got: {fail_resp}"
    );

    let _ = stop_tx.send(true);
    server.await.unwrap();
}

/// Finding 4a: Verify negotiated HTTP/2 SETTINGS and initial connection WINDOW_UPDATE over
/// real TCP connections for both `Http2Tuning::streaming` and `Http2Tuning::api`.
#[tokio::test]
async fn http2_real_connection_negotiates_exact_settings_and_connection_window_for_both_presets() {
    for (name, cfg) in [
        (
            "streaming",
            HttpServerConfig::streaming(8, Duration::from_secs(2), Duration::from_secs(1)),
        ),
        (
            "api",
            HttpServerConfig::api(8, Duration::from_secs(2), Duration::from_secs(1)),
        ),
    ] {
        let tuning = cfg.http2;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop_tx, stop_rx) = watch::channel(false);
        let server = tokio::spawn(async move {
            serve_http(listener, cfg, stop_rx, |_req, _peer| async {
                Response::new(Full::new(Bytes::from_static(b"ok")))
            })
            .await
            .unwrap();
        });

        let mut stream = TcpStream::connect(addr).await.unwrap();
        let mut client_preface = Vec::with_capacity(H2_PREFACE.len() + 9);
        client_preface.extend_from_slice(H2_PREFACE);
        client_preface.extend_from_slice(&encode_h2_frame(FRAME_SETTINGS, 0, 0, &[]));
        stream.write_all(&client_preface).await.unwrap();

        let mut settings = BTreeMap::new();
        let mut conn_window_update: Option<u32> = None;
        for _ in 0..8 {
            let (ftype, flags, sid, payload) = read_h2_frame(&mut stream).await;
            if ftype == FRAME_SETTINGS && (flags & FLAG_ACK) == 0 && sid == 0 {
                assert_eq!(payload.len() % 6, 0);
                for chunk in payload.as_chunks::<6>().0 {
                    let id = u16::from_be_bytes([chunk[0], chunk[1]]);
                    let val = u32::from_be_bytes([chunk[2], chunk[3], chunk[4], chunk[5]]);
                    settings.insert(id, val);
                }
            } else if ftype == FRAME_WINDOW_UPDATE && sid == 0 {
                assert_eq!(payload.len(), 4);
                conn_window_update = Some(
                    u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]])
                        & 0x7fff_ffff,
                );
            }
            if !settings.is_empty() && conn_window_update.is_some() {
                break;
            }
        }

        assert_eq!(
            settings.get(&SETTINGS_MAX_CONCURRENT_STREAMS).copied(),
            Some(tuning.max_concurrent_streams),
            "{name}: SETTINGS_MAX_CONCURRENT_STREAMS"
        );
        assert_eq!(
            settings.get(&SETTINGS_INITIAL_WINDOW_SIZE).copied(),
            Some(tuning.initial_stream_window_size),
            "{name}: SETTINGS_INITIAL_WINDOW_SIZE"
        );
        assert_eq!(
            settings.get(&SETTINGS_MAX_FRAME_SIZE).copied(),
            Some(tuning.max_frame_size),
            "{name}: SETTINGS_MAX_FRAME_SIZE"
        );
        assert_eq!(
            settings.get(&SETTINGS_MAX_HEADER_LIST_SIZE).copied(),
            Some(tuning.max_header_list_size),
            "{name}: SETTINGS_MAX_HEADER_LIST_SIZE"
        );
        assert_eq!(
            65_535u32 + conn_window_update.expect("missing initial connection WINDOW_UPDATE"),
            tuning.initial_connection_window_size,
            "{name}: effective initial connection window"
        );

        drop(stream);
        let _ = stop_tx.send(true);
        server.await.unwrap();
    }
}

/// Finding 4b: Verify connection-level flow-control enforcement over a real HTTP/2 connection:
/// filling the exact `api` connection window (2 MiB across 8 unread 256 KiB streams) and sending
/// 1 extra byte on stream 9 (whose own stream window is still 256 KiB) triggers GOAWAY
/// `FLOW_CONTROL_ERROR`.
#[tokio::test]
async fn http2_enforces_connection_flow_control_window_over_real_connection() {
    let cfg = HttpServerConfig::api(8, Duration::from_secs(2), Duration::from_secs(1));
    let tuning = cfg.http2;
    let release = Arc::new(Notify::new());
    let release_srv = Arc::clone(&release);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = watch::channel(false);
    let server = tokio::spawn(async move {
        serve_http(listener, cfg, stop_rx, move |req, _peer| {
            let rel = Arc::clone(&release_srv);
            async move {
                // Keep `req` alive and unread so stream & connection receive windows do not replenish.
                let _keep_req = req;
                rel.notified().await;
                Response::new(Full::new(Bytes::from_static(b"done")))
            }
        })
        .await
        .unwrap();
    });

    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut handshake = Vec::new();
    handshake.extend_from_slice(H2_PREFACE);
    handshake.extend_from_slice(&encode_h2_frame(FRAME_SETTINGS, 0, 0, &[]));
    stream.write_all(&handshake).await.unwrap();

    let (mut saw_settings, mut saw_conn_wu) = (false, false);
    while !(saw_settings && saw_conn_wu) {
        let (ftype, flags, sid, _payload) = read_h2_frame(&mut stream).await;
        if ftype == FRAME_SETTINGS && (flags & FLAG_ACK) == 0 && sid == 0 {
            saw_settings = true;
            stream
                .write_all(&encode_h2_frame(FRAME_SETTINGS, FLAG_ACK, 0, &[]))
                .await
                .unwrap();
        } else if ftype == FRAME_WINDOW_UPDATE && sid == 0 {
            saw_conn_wu = true;
        }
    }

    let hpack_post: &[u8] = b"\x83\x84\x86\x01\x09localhost";
    let chunk = vec![b'x'; tuning.max_frame_size as usize];
    let frames_per_stream = tuning.initial_stream_window_size / tuning.max_frame_size;
    let streams_to_fill_conn =
        tuning.initial_connection_window_size / tuning.initial_stream_window_size;
    assert_eq!(
        streams_to_fill_conn * tuning.initial_stream_window_size,
        tuning.initial_connection_window_size
    );

    for i in 0..streams_to_fill_conn {
        let sid = 1 + 2 * i;
        stream
            .write_all(&encode_h2_frame(
                FRAME_HEADERS,
                FLAG_END_HEADERS,
                sid,
                hpack_post,
            ))
            .await
            .unwrap();
        for _ in 0..frames_per_stream {
            stream
                .write_all(&encode_h2_frame(FRAME_DATA, 0, sid, &chunk))
                .await
                .unwrap();
        }
    }

    // Exceed ONLY the connection-level window by 1 byte on a fresh stream with full stream window.
    let overflow_sid = 1 + 2 * streams_to_fill_conn;
    stream
        .write_all(&encode_h2_frame(
            FRAME_HEADERS,
            FLAG_END_HEADERS,
            overflow_sid,
            hpack_post,
        ))
        .await
        .unwrap();
    stream
        .write_all(&encode_h2_frame(FRAME_DATA, 0, overflow_sid, b"!"))
        .await
        .unwrap();

    let mut goaway_err = None;
    for _ in 0..16 {
        let (ftype, _flags, sid, payload) = read_h2_frame(&mut stream).await;
        if ftype == FRAME_GOAWAY && sid == 0 && payload.len() >= 8 {
            goaway_err = Some(u32::from_be_bytes([
                payload[4], payload[5], payload[6], payload[7],
            ]));
            break;
        }
    }
    assert_eq!(
        goaway_err,
        Some(H2_ERR_FLOW_CONTROL_ERROR),
        "expected GOAWAY FLOW_CONTROL_ERROR when exceeding connection flow-control window"
    );

    release.notify_waiters();
    drop(stream);
    let _ = stop_tx.send(true);
    server.await.unwrap();
}

#[cfg(feature = "http-mtls")]
mod mtls_alpn_and_deadline_tests {
    use super::*;
    use arc_swap::ArcSwap;
    use pki::{PeerRole, test_support::TestPki};
    use rustls::pki_types::ServerName;
    use std::sync::atomic::{AtomicUsize, Ordering};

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

    /// Finding 1 (TLS H2 startup): A peer that completes TLS with ALPN `h2` and stalls before
    /// sending the HTTP/2 preface must time out and release its accept-loop permit.
    #[tokio::test]
    async fn stalled_h2_alpn_connection_releases_permit_after_header_timeout() {
        let pki = TestPki::generate("gateway-kit-alpn-test").unwrap();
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
        let _stalled_tls = h2_conn
            .connect(
                ServerName::try_from("localhost").unwrap(),
                TcpStream::connect(addr).await.unwrap(),
            )
            .await
            .unwrap();

        let resp = send_mtls(
            &pki,
            &cli_cert,
            &cli_key,
            addr,
            &[b"http/1.1"],
            b"GET /ok HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 200 OK"));

        let _ = stop_tx.send(true);
        server.await.unwrap();
    }

    async fn start_counting_mtls(
        tls: crate::http::ClusterTlsSlot,
    ) -> (
        SocketAddr,
        Arc<AtomicUsize>,
        watch::Sender<bool>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop_tx, stop_rx) = watch::channel(false);
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = Arc::clone(&hits);
        let handle = tokio::spawn(async move {
            let handler = move |_req, _principal, _peer| {
                let hits = Arc::clone(&hits_srv);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    Response::new(Full::new(Bytes::from_static(b"ok")))
                }
            };
            let cfg = HttpServerConfig::api(16, Duration::from_secs(2), Duration::from_secs(1));
            serve_http_mtls(listener, tls, cfg, stop_rx, handler)
                .await
                .unwrap();
        });
        (addr, hits, stop_tx, handle)
    }

    /// Finding 2: Negotiated TLS ALPN strictly pins the HTTP parser so protocol mismatches
    /// never reach the handler, while clients without ALPN explicitly fall back to HTTP/1.1.
    #[tokio::test]
    async fn tls_alpn_protocol_mismatch_never_reaches_handler() {
        let pki = TestPki::generate("gateway-kit-alpn-test").unwrap();
        let (srv_cert, srv_key) = pki.issue(PeerRole::GatewayS3, "gw-s3-1").unwrap();
        let (cli_cert, cli_key) = pki.issue(PeerRole::Edge, "edge-1").unwrap();
        let tls = dual_alpn_tls(&pki, &srv_cert, &srv_key);
        let (addr, hits, stop_tx, server) = start_counting_mtls(tls).await;
        let h1_get = b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";

        let _ = send_mtls(&pki, &cli_cert, &cli_key, addr, &[b"http/1.1"], H2_PREFACE).await;
        assert_eq!(hits.load(Ordering::SeqCst), 0);

        let resp = send_mtls(&pki, &cli_cert, &cli_key, addr, &[b"h2"], h1_get).await;
        assert!(resp.is_empty());
        assert_eq!(hits.load(Ordering::SeqCst), 0);

        let _ = send_mtls(&pki, &cli_cert, &cli_key, addr, &[], H2_PREFACE).await;
        assert_eq!(hits.load(Ordering::SeqCst), 0);

        let ok = send_mtls(&pki, &cli_cert, &cli_key, addr, &[], h1_get).await;
        assert!(String::from_utf8_lossy(&ok).starts_with("HTTP/1.1 200 OK"));
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        let _ = stop_tx.send(true);
        server.await.unwrap();
    }
}
