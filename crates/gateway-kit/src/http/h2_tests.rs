use super::*;
use bytes::Bytes;
use http::{HeaderValue, Request, Response, StatusCode, Version, header};
use http_body_util::{BodyExt, Full};
use std::{
    net::{IpAddr, Ipv4Addr},
    time::Duration,
};

#[test]
fn http2_tuning_presets_enforce_bounded_non_adaptive_windows() {
    let streaming = Http2Tuning::streaming();
    assert!(!streaming.adaptive_window);
    assert_eq!(streaming.initial_stream_window_size, 1_048_576);
    assert_eq!(streaming.initial_connection_window_size, 4_194_304);
    assert_eq!(streaming.max_frame_size, 65_536);
    assert_eq!(streaming.max_concurrent_streams, 64);
    assert_eq!(streaming.max_header_list_size, 65_536);
    assert_eq!(streaming.keep_alive_interval, Some(Duration::from_secs(20)));
    assert_eq!(streaming.keep_alive_timeout, Duration::from_secs(10));

    let api = Http2Tuning::api();
    assert!(!api.adaptive_window);
    assert_eq!(api.initial_stream_window_size, 262_144);
    assert_eq!(api.initial_connection_window_size, 2_097_152);
    assert_eq!(api.max_frame_size, 16_384);
    assert_eq!(api.max_concurrent_streams, 128);
    assert_eq!(api.max_header_list_size, 32_768);
    assert_eq!(api.keep_alive_interval, Some(Duration::from_secs(20)));
    assert_eq!(api.keep_alive_timeout, Duration::from_secs(10));

    // Verify reusable builder factories construct cleanly for both presets.
    let _ = build_http1_builder(Duration::from_secs(5));
    let _ = build_http2_builder(&streaming);
    let _ = build_http2_builder(&api);
}

#[test]
fn normalize_h2_authority_host_enforces_rfc9113_parity_and_smuggling_rejection() {
    // 1. HTTP/1.1 is untouched.
    let mut h1 = Request::builder()
        .version(Version::HTTP_11)
        .uri("http://example.com/obj")
        .body(())
        .unwrap();
    assert_eq!(normalize_h2_authority_host(&mut h1), Ok(()));
    assert!(!h1.headers().contains_key(header::HOST));

    // 2. HTTP/2 with :authority and absent Host injects Host: <authority>.
    let mut h2_inject = Request::builder()
        .version(Version::HTTP_2)
        .uri("https://s3.gamja.local:8443/bucket/key")
        .body(())
        .unwrap();
    assert_eq!(normalize_h2_authority_host(&mut h2_inject), Ok(()));
    assert_eq!(
        h2_inject
            .headers()
            .get(header::HOST)
            .and_then(|v| v.to_str().ok()),
        Some("s3.gamja.local:8443")
    );

    // 3. HTTP/2 with matching :authority and Host (case-insensitive) succeeds.
    let mut h2_match = Request::builder()
        .version(Version::HTTP_2)
        .uri("https://S3.Gamja.Local/bucket/key")
        .header(header::HOST, "s3.gamja.local")
        .body(())
        .unwrap();
    assert_eq!(normalize_h2_authority_host(&mut h2_match), Ok(()));

    // 4. HTTP/2 with mismatched :authority and Host fails closed with 400.
    let mut h2_mismatch = Request::builder()
        .version(Version::HTTP_2)
        .uri("https://s3.gamja.local/bucket/key")
        .header(header::HOST, "evil.example")
        .body(())
        .unwrap();
    assert_eq!(
        normalize_h2_authority_host(&mut h2_mismatch),
        Err(StatusCode::BAD_REQUEST)
    );

    // 5. HTTP/2 with duplicate Host headers fails closed with 400.
    let mut h2_dup = Request::builder()
        .version(Version::HTTP_2)
        .uri("https://s3.gamja.local/bucket/key")
        .body(())
        .unwrap();
    h2_dup
        .headers_mut()
        .append(header::HOST, HeaderValue::from_static("s3.gamja.local"));
    h2_dup
        .headers_mut()
        .append(header::HOST, HeaderValue::from_static("s3.gamja.local"));
    assert_eq!(
        normalize_h2_authority_host(&mut h2_dup),
        Err(StatusCode::BAD_REQUEST)
    );

    // 6. HTTP/2 with deprecated userinfo '@' in :authority fails closed with 400.
    let mut h2_userinfo = Request::builder()
        .version(Version::HTTP_2)
        .uri("https://user@s3.gamja.local/bucket/key")
        .body(())
        .unwrap();
    assert_eq!(
        normalize_h2_authority_host(&mut h2_userinfo),
        Err(StatusCode::BAD_REQUEST)
    );
}

#[tokio::test]
async fn serve_http_fails_closed_on_non_loopback_when_tls_required() {
    let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
    let (_tx, rx) = tokio::sync::watch::channel(false);
    let cfg = HttpServerConfig::api(16, Duration::from_secs(2), Duration::from_secs(1));
    let err = serve_http(listener, cfg, rx, |_req, _peer| async {
        Response::new(Full::new(Bytes::new()))
    })
    .await
    .unwrap_err();
    assert_eq!(err.kind(), model::ErrorKind::InvalidArgument);
}

#[cfg(feature = "http-mtls")]
mod mtls_tests {
    use super::*;
    use arc_swap::ArcSwap;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use pki::{PeerRole, test_support::TestPki};
    use rustls::pki_types::ServerName;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use tokio::net::{TcpListener, TcpStream};

    fn issue_h2_leaf(pki: &TestPki, role: PeerRole, node_id: &str) -> (String, String) {
        pki.issue_with_sans(
            role,
            node_id,
            &["localhost", "s3.gamja.local"],
            &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        )
        .unwrap()
    }

    #[tokio::test]
    async fn serve_http_mtls_handles_h2_multiplexing_h11_fallback_host_mismatch_and_role_allowlist()
    {
        let pki = TestPki::generate("gateway-kit-h2-test").unwrap();
        let (srv_cert, srv_key) = issue_h2_leaf(&pki, PeerRole::GatewayS3, "gw-s3-1");
        let (edge_cert, edge_key) = issue_h2_leaf(&pki, PeerRole::Edge, "edge-1");
        let (agent_cert, agent_key) = issue_h2_leaf(&pki, PeerRole::Agent, "agent-1");

        let acceptor =
            pki::tls::cluster_http_mtls(srv_cert.as_bytes(), srv_key.as_bytes(), pki.ca_bytes())
                .unwrap();
        let tls_slot = Arc::new(ArcSwap::from_pointee(acceptor));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = Arc::clone(&hits);

        let cfg = HttpServerConfig::streaming(32, Duration::from_secs(5), Duration::from_secs(2))
            .with_allowed_roles([PeerRole::Edge]);

        let server = tokio::spawn(async move {
            serve_http_mtls(
                listener,
                tls_slot,
                cfg,
                stop_rx,
                move |req, principal, _| {
                    let hits = Arc::clone(&hits_srv);
                    async move {
                        hits.fetch_add(1, Ordering::AcqRel);
                        let host = req
                            .headers()
                            .get(header::HOST)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_owned();
                        let ext_role = req
                            .extensions()
                            .get::<pki::PeerPrincipal>()
                            .map(|p| p.role)
                            .unwrap();
                        assert_eq!(ext_role, principal.role);
                        let ver = if req.version() == Version::HTTP_2 {
                            "h2"
                        } else {
                            "h1"
                        };
                        let body = format!("{ver}:{host}:{}", principal.node_id);
                        Response::new(Full::new(Bytes::from(body)))
                    }
                },
            )
            .await
            .unwrap();
        });

        // A. ALPN `h2` concurrent multiplexed requests with :authority and NO Host header.
        let h2_conn = pki
            .client_connector_with_alpn(
                edge_cert.as_bytes(),
                edge_key.as_bytes(),
                &[pki::tls::ALPN_H2],
            )
            .unwrap();
        let tcp = TcpStream::connect(addr).await.unwrap();
        let tls_stream = h2_conn
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();
        assert_eq!(
            tls_stream.get_ref().1.alpn_protocol(),
            Some(b"h2".as_slice())
        );

        let (mut sender, conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls_stream))
                .await
                .unwrap();
        let conn_task = tokio::spawn(conn);

        let mut futs = Vec::new();
        for i in 0..8 {
            let req = Request::builder()
                .version(Version::HTTP_2)
                .uri(format!("https://s3.gamja.local/obj/{i}"))
                .body(Full::new(Bytes::new()))
                .unwrap();
            futs.push(sender.send_request(req));
        }
        for fut in futs {
            let resp = fut.await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let bytes = resp.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(&bytes[..], b"h2:s3.gamja.local:edge-1");
        }
        assert_eq!(hits.load(Ordering::Acquire), 8);

        // B. HTTP/2 mismatched :authority vs Host fails closed with 400 without invoking handler.
        let bad_req = Request::builder()
            .version(Version::HTTP_2)
            .uri("https://s3.gamja.local/obj/bad")
            .header(header::HOST, "evil.example")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let bad_resp = sender.send_request(bad_req).await.unwrap();
        assert_eq!(bad_resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(hits.load(Ordering::Acquire), 8);
        drop(sender);
        let _ = conn_task.await;

        // C. ALPN `http/1.1` fallback on the same mTLS server.
        let h1_conn = pki
            .client_connector_with_alpn(
                edge_cert.as_bytes(),
                edge_key.as_bytes(),
                &[pki::tls::ALPN_HTTP11],
            )
            .unwrap();
        let tcp1 = TcpStream::connect(addr).await.unwrap();
        let tls1 = h1_conn
            .connect(ServerName::try_from("localhost").unwrap(), tcp1)
            .await
            .unwrap();
        assert_eq!(
            tls1.get_ref().1.alpn_protocol(),
            Some(b"http/1.1".as_slice())
        );
        let (mut s1, c1) = hyper::client::conn::http1::handshake(TokioIo::new(tls1))
            .await
            .unwrap();
        let c1_task = tokio::spawn(c1);
        let req1 = Request::builder()
            .uri("/h1-check")
            .header(header::HOST, "s3.gamja.local")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let resp1 = s1.send_request(req1).await.unwrap();
        assert_eq!(resp1.status(), StatusCode::OK);
        let bytes1 = resp1.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&bytes1[..], b"h1:s3.gamja.local:edge-1");
        assert_eq!(hits.load(Ordering::Acquire), 9);
        drop(s1);
        let _ = c1_task.await;

        // D. Unauthorized PeerRole (Agent) fails closed with 403 without invoking handler.
        let agent_conn = pki
            .client_connector_with_alpn(
                agent_cert.as_bytes(),
                agent_key.as_bytes(),
                &[pki::tls::ALPN_H2],
            )
            .unwrap();
        let tcp_a = TcpStream::connect(addr).await.unwrap();
        let tls_a = agent_conn
            .connect(ServerName::try_from("localhost").unwrap(), tcp_a)
            .await
            .unwrap();
        let (mut sa, ca) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls_a))
                .await
                .unwrap();
        let ca_task = tokio::spawn(ca);
        let req_a = Request::builder()
            .version(Version::HTTP_2)
            .uri("https://s3.gamja.local/forbidden")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let resp_a = sa.send_request(req_a).await.unwrap();
        assert_eq!(resp_a.status(), StatusCode::FORBIDDEN);
        assert_eq!(hits.load(Ordering::Acquire), 9);
        drop(sa);
        let _ = ca_task.await;

        let _ = stop_tx.send(true);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn serve_http_mtls_supports_live_tls_acceptor_hot_reload() {
        let pki = TestPki::generate("gateway-kit-h2-test").unwrap();
        let (srv_cert1, srv_key1) = issue_h2_leaf(&pki, PeerRole::GatewayTable, "gw-table-1");
        let (srv_cert2, srv_key2) = issue_h2_leaf(&pki, PeerRole::GatewayTable, "gw-table-1");
        let (edge_cert, edge_key) = issue_h2_leaf(&pki, PeerRole::Edge, "edge-1");

        let acceptor1 =
            pki::tls::cluster_http_mtls(srv_cert1.as_bytes(), srv_key1.as_bytes(), pki.ca_bytes())
                .unwrap();
        let tls_slot = Arc::new(ArcSwap::from_pointee(acceptor1));
        let tls_reload = Arc::clone(&tls_slot);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let cfg = HttpServerConfig::api(16, Duration::from_secs(5), Duration::from_secs(2));

        let server = tokio::spawn(async move {
            serve_http_mtls(listener, tls_slot, cfg, stop_rx, |_req, _, _| async {
                Response::new(Full::new(Bytes::from_static(b"ok")))
            })
            .await
            .unwrap();
        });

        let connector = pki
            .client_connector_with_alpn(
                edge_cert.as_bytes(),
                edge_key.as_bytes(),
                &[pki::tls::ALPN_H2],
            )
            .unwrap();

        // Connect before reload and record server leaf DER.
        let tls1 = connector
            .connect(
                ServerName::try_from("localhost").unwrap(),
                TcpStream::connect(addr).await.unwrap(),
            )
            .await
            .unwrap();
        let leaf1 = tls1.get_ref().1.peer_certificates().unwrap()[0]
            .as_ref()
            .to_vec();
        drop(tls1);

        // Hot-reload TlsAcceptor with rotated server certificate.
        let acceptor2 =
            pki::tls::cluster_http_mtls(srv_cert2.as_bytes(), srv_key2.as_bytes(), pki.ca_bytes())
                .unwrap();
        tls_reload.store(Arc::new(acceptor2));

        // New connection observes rotated server leaf cert and serves HTTP/2.
        let tls2 = connector
            .connect(
                ServerName::try_from("localhost").unwrap(),
                TcpStream::connect(addr).await.unwrap(),
            )
            .await
            .unwrap();
        let leaf2 = tls2.get_ref().1.peer_certificates().unwrap()[0]
            .as_ref()
            .to_vec();
        assert_ne!(
            leaf1, leaf2,
            "hot-reloaded server must present rotated leaf cert"
        );

        let (mut sender, conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls2))
                .await
                .unwrap();
        let conn_task = tokio::spawn(conn);
        let resp = sender
            .send_request(
                Request::builder()
                    .version(Version::HTTP_2)
                    .uri("https://localhost/ping")
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        drop(sender);
        let _ = conn_task.await;

        let _ = stop_tx.send(true);
        server.await.unwrap();
    }

    #[cfg(feature = "sigv4")]
    #[tokio::test]
    async fn h2_mtls_authority_without_host_passes_sigv4_edge_transport_and_origin_guard() {
        use crate::sigv4::{GatewaySigV4Authorizer, QuarantineMode};
        use auth::{
            Authority, Config,
            http::front_door::{CsrfOriginGuard, FrontDoorTransport},
            sigv4::{SigV4Credentials, SigV4Request, sha256_hex, sign_v4},
            static_key::CreateStaticKeyRequest,
        };
        use contracts::{table::PlatformTableClient, test_support::MemTable};

        const AMZ_DATE: &str = "20231114T221320Z";
        const NOW: u64 = 1_700_000_000;

        let mut auth_cfg = Config::new("https://s3.gamja.local").unwrap();
        auth_cfg.network.allow_insecure_loopback = true;
        let tables = PlatformTableClient::from_unified(Arc::new(MemTable::new()));
        let authority = Authority::new(tables, auth_cfg).await.unwrap();
        let created = authority
            .create_static_key_as_root(CreateStaticKeyRequest {
                name: "h2-mtls-test".into(),
                ..Default::default()
            })
            .await
            .unwrap();
        let ak = created.access_key;
        let sk = created.secret_access_key.expose_secret().to_owned();

        let authorizer = Arc::new(GatewaySigV4Authorizer::new(
            "us-east-1",
            &["s3"],
            300,
            Some(authority),
        ));
        let origin_guard = Arc::new(CsrfOriginGuard::new("https://s3.gamja.local").unwrap());

        let pki = TestPki::generate("gateway-kit-h2-test").unwrap();
        let (srv_cert, srv_key) = issue_h2_leaf(&pki, PeerRole::GatewayS3, "gw-s3-sigv4");
        let (edge_cert, edge_key) = issue_h2_leaf(&pki, PeerRole::Edge, "edge-sigv4");

        let acceptor =
            pki::tls::cluster_http_mtls(srv_cert.as_bytes(), srv_key.as_bytes(), pki.ca_bytes())
                .unwrap();
        let tls_slot = Arc::new(ArcSwap::from_pointee(acceptor));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);

        let cfg = HttpServerConfig::streaming(16, Duration::from_secs(5), Duration::from_secs(2))
            .with_allowed_roles([PeerRole::Edge]);

        let authz_srv = Arc::clone(&authorizer);
        let guard_srv = Arc::clone(&origin_guard);
        let ak_srv = ak.clone();
        let server = tokio::spawn(async move {
            serve_http_mtls(
                listener,
                tls_slot,
                cfg,
                stop_rx,
                move |req, principal, peer| {
                    let authz = Arc::clone(&authz_srv);
                    let guard = Arc::clone(&guard_srv);
                    let expected_ak = ak_srv.clone();
                    async move {
                        assert_eq!(req.version(), Version::HTTP_2);
                        // 1. OriginGuard Host check succeeds using :authority-normalized Host.
                        guard.verify_host(req.headers()).unwrap();

                        // 2. Forwarded-trust SSOT trusts PeerRole::Edge cryptographically (no IP allowlist).
                        let transport = authz.resolve_edge_transport(
                            Some(peer.ip()),
                            Some(&principal),
                            req.headers(),
                        );
                        assert_eq!(
                            transport,
                            FrontDoorTransport::resolved(
                                Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42))),
                                Some(true),
                            )
                        );

                        // 3. GatewaySigV4Authorizer verifies signature transparently over H2.
                        let (parts, body) = req.into_parts();
                        let payload = body.collect().await.unwrap().to_bytes();
                        let verified = authz
                            .verify_session_at(
                                SigV4Request {
                                    method: parts.method.as_str(),
                                    path: parts.uri.path(),
                                    query: parts.uri.query().unwrap_or(""),
                                    headers: &parts.headers,
                                    body: &payload,
                                },
                                QuarantineMode::AlwaysBlock,
                                NOW,
                            )
                            .await
                            .unwrap();
                        assert_eq!(verified.access_key, expected_ak);
                        Response::new(Full::new(Bytes::from_static(b"verified")))
                    }
                },
            )
            .await
            .unwrap();
        });

        let payload = b"hello-h2-sigv4";
        let payload_hash = sha256_hex(payload);
        let sig_auth = sign_v4(
            SigV4Credentials {
                access_key: &ak,
                secret_key: &sk,
                region: "us-east-1",
                service: "s3",
            },
            "PUT",
            "/bucket/item.txt",
            "",
            &[
                ("host", "s3.gamja.local"),
                (contracts::headers::amz::CONTENT_SHA256, &payload_hash),
                (contracts::headers::amz::DATE, AMZ_DATE),
            ],
            AMZ_DATE,
            &payload_hash,
        );

        let connector = pki
            .client_connector_with_alpn(
                edge_cert.as_bytes(),
                edge_key.as_bytes(),
                &[pki::tls::ALPN_H2],
            )
            .unwrap();
        let tls = connector
            .connect(
                ServerName::try_from("localhost").unwrap(),
                TcpStream::connect(addr).await.unwrap(),
            )
            .await
            .unwrap();
        let (mut sender, conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
                .await
                .unwrap();
        let conn_task = tokio::spawn(conn);

        // Send HTTP/2 request with `:authority = s3.gamja.local` and NO explicit `Host` header.
        let req = Request::builder()
            .method("PUT")
            .version(Version::HTTP_2)
            .uri("https://s3.gamja.local/bucket/item.txt")
            .header(contracts::headers::amz::CONTENT_SHA256, &payload_hash)
            .header(contracts::headers::amz::DATE, AMZ_DATE)
            .header(header::AUTHORIZATION, sig_auth)
            .header("x-forwarded-for", "203.0.113.42")
            .header("x-forwarded-proto", "https")
            .body(Full::new(Bytes::from_static(payload)))
            .unwrap();
        assert!(!req.headers().contains_key(header::HOST));

        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"verified");

        drop(sender);
        let _ = conn_task.await;
        let _ = stop_tx.send(true);
        server.await.unwrap();
    }
}
