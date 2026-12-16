//! Test-only harness (feature `test-support`) proving the cluster API listener contract that
//! every `serve_api_http` gateway must uphold over HTTP/2 mTLS:
//! 1. a SigV4 request signed for `host = :authority` and sent WITHOUT a `Host` header verifies;
//! 2. a request whose `Host` disagrees with `:authority` is rejected with `400`;
//! 3. a peer whose `PeerRole` is outside the listener allowlist is rejected with `403`.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::missing_panics_doc)]

pub mod readiness;
pub mod stack;
pub mod web_identity;

use super::ClusterTlsSlot;
use bytes::Bytes;
use http::{HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};
use pki::{CaAuthority, LEAF_CERT_TTL_SECS, LeafCertSpec, PeerRole, generate_keypair_and_pop};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::net::TcpStream;

/// Serve a case-local HTTP/1 peer. Handlers receive the bound address for discovery URLs.
pub async fn spawn_http<F, Fut, B>(
    keep_alive: bool,
    handler: F,
) -> (SocketAddr, tokio::task::JoinHandle<()>)
where
    F: Fn(SocketAddr, SocketAddr, hyper::Request<hyper::body::Incoming>) -> Fut
        + Send
        + Sync
        + 'static,
    Fut: std::future::Future<Output = Response<B>> + Send + 'static,
    B: hyper::body::Body + Send + 'static,
    B::Data: Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let handler = Arc::new(handler);
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        // Aborting the fixture also drops any live keep-alive connections.
        let mut connections = tokio::task::JoinSet::new();
        loop {
            let (stream, peer) = streaming::net::accept_resilient(&listener).await;
            while let Some(result) = connections.try_join_next() {
                result.unwrap();
            }
            let handler = handler.clone();
            connections.spawn(async move {
                let svc = hyper::service::service_fn(move |req| {
                    let handler = handler.clone();
                    async move { Ok::<_, std::convert::Infallible>(handler(addr, peer, req).await) }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .keep_alive(keep_alive)
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    (addr, task)
}
/// Throwaway cluster CA issuing role-specific leaves (`localhost` / `127.0.0.1` SANs).
pub struct ClusterTestPki {
    ca: CaAuthority,
    ca_pem: String,
    serial: AtomicU64,
}

impl Default for ClusterTestPki {
    fn default() -> Self {
        Self::new()
    }
}

impl ClusterTestPki {
    pub fn new() -> Self {
        let (mat, ca) = CaAuthority::generate("gateway-kit-test", model::time::now_secs()).unwrap();
        Self {
            ca,
            ca_pem: mat.cert_pem,
            serial: AtomicU64::new(100),
        }
    }

    /// The cluster CA certificate (PEM).
    pub fn ca_pem(&self) -> &str {
        &self.ca_pem
    }

    /// Issue a `role` leaf `(cert_pem, key_pem)` with `localhost` / `127.0.0.1` SANs.
    pub fn leaf(&self, role: PeerRole, node_id: &str) -> (String, String) {
        let kp = generate_keypair_and_pop(|_| b"gateway-kit-test-pop".to_vec()).unwrap();
        let leaf = self
            .ca
            .sign_leaf(&LeafCertSpec {
                serial: self.serial.fetch_add(1, Ordering::Relaxed),
                role,
                node_id,
                dns_names: &["localhost".to_owned()],
                ip_addrs: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
                pubkey_sec1: &kp.pubkey_sec1,
                ttl_secs: LEAF_CERT_TTL_SECS,
                now_unix_secs: model::time::now_secs(),
            })
            .unwrap();
        (leaf.cert_pem, kp.key_pem.to_string())
    }

    pub fn leaf_bytes(&self, role: PeerRole, node_id: &str) -> (Vec<u8>, Vec<u8>) {
        let (cert, key) = self.leaf(role, node_id);
        (cert.into_bytes(), key.into_bytes())
    }

    /// A [`ClusterTlsSlot`] (listener acceptor + client connector) presenting a `role` leaf.
    pub fn slot(&self, role: PeerRole, node_id: &str) -> ClusterTlsSlot {
        let (cert, key) = self.leaf(role, node_id);
        super::ClusterTlsReloader::new()
            .install_material(cert.as_bytes(), key.as_bytes(), self.ca_pem.as_bytes())
            .unwrap()
    }
}

/// An HTTP/1.1 [`HttpClient`](transport::http_client::HttpClient) presenting the cluster leaf
/// `cert_pem`/`key_pem` and verifying servers against `ca_pem` under the cluster peer policy
/// (CA chain + SAN), for tests that drive a bootstrapped gateway's `serve_api_http` listener
/// as a cluster peer (typically `PeerRole::Edge`) via `https://127.0.0.1:<port>` URLs.
/// ALPN is pinned to `http/1.1` because the transport client speaks HTTP/1.1 only.
pub fn cluster_peer_http_client(
    cert_pem: &[u8],
    key_pem: &[u8],
    ca_pem: &[u8],
) -> transport::http_client::HttpClient {
    let strict = pki::tls::client_http_mtls_config(cert_pem, key_pem, ca_pem).unwrap();
    let mut cfg = (*strict).clone();
    cfg.alpn_protocols = vec![pki::tls::ALPN_HTTP11.to_vec()];
    transport::http_client::HttpClient::new(transport::http_client::HttpClientConfig {
        tls: transport::http_client::TlsMode::Custom(Arc::new(cfg)),
        ..Default::default()
    })
    .unwrap()
}

/// Dial one HTTP/2 mTLS connection with `client` (SNI `localhost`, ALPN `h2` asserted).
/// The returned sender is cloneable: every clone multiplexes streams on the same connection.
pub async fn h2_connect<B>(
    client: &ClusterTlsSlot,
    addr: SocketAddr,
) -> hyper::client::conn::http2::SendRequest<B>
where
    B: hyper::body::Body + Unpin + Send + 'static,
    B::Data: Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    h2_connect_at(client, addr, "localhost").await
}

/// Dial using the DNS name or IP SAN required by the scenario.
pub async fn h2_connect_at<B>(
    client: &ClusterTlsSlot,
    addr: SocketAddr,
    server_name: &str,
) -> hyper::client::conn::http2::SendRequest<B>
where
    B: hyper::body::Body + Unpin + Send + 'static,
    B::Data: Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let tcp = TcpStream::connect(addr).await.unwrap();
    let name = pki::tls::parse_server_name(server_name).unwrap();
    let tls = client.load().connector.connect(name, tcp).await.unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(pki::tls::ALPN_H2));
    let (sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .unwrap();
    tokio::spawn(conn);
    sender
}

/// Send `req` over a fresh HTTP/2 mTLS connection dialed with `client` (SNI `localhost`).
/// The request URI must be absolute (`https://localhost:<port>/...`): it becomes `:authority`.
pub async fn h2_send(
    client: &ClusterTlsSlot,
    addr: SocketAddr,
    req: Request<Full<Bytes>>,
) -> Response<Bytes> {
    let mut sender = h2_connect(client, addr).await;
    let resp = sender.send_request(req).await.unwrap();
    let (parts, body) = resp.into_parts();
    let body = body
        .collect()
        .await
        .map(|b| b.to_bytes())
        .unwrap_or_default();
    Response::from_parts(parts, body)
}

/// Start an `auth::Authority` on an in-memory table holding one static key with `policy_json`.
/// Returns `(authority, access_key, secret_key)`.
pub async fn static_key_authority(policy_json: &str) -> (Arc<auth::Authority>, String, String) {
    let tables = contracts::table::PlatformTableClient::from_unified(Arc::new(
        contracts::test_support::MemTable::new(),
    ));
    static_key_with_tables(policy_json, tables).await
}

async fn static_key_with_tables(
    policy_json: &str,
    tables: contracts::table::PlatformTableClient,
) -> (Arc<auth::Authority>, String, String) {
    let mut cfg = auth::Config::new("http://127.0.0.1:8080").unwrap();
    cfg.network.allow_insecure_loopback = true;
    let password = "GatewayKit-Test-Admin-1234!";
    cfg.providers.bootstrap_admin_password = Some(password.to_owned().into());
    let authority = auth::Authority::new(tables, cfg).await.unwrap();
    let sess = authority
        .local_login(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            "admin",
            password.to_owned().into(),
        )
        .await
        .unwrap();
    let created = authority
        .create_static_key(
            &sess.cookie,
            &sess.csrf_token,
            auth::static_key::CreateStaticKeyRequest {
                name: "h2-contract-key".into(),
                description: "cluster API listener contract".into(),
                namespace: None,
                role_arn: None,
                policy_json: Some(policy_json.to_owned()),
                expires_at: None,
            },
        )
        .await
        .unwrap();
    let sk = created.secret_access_key.expose_secret().to_owned();
    (authority, created.access_key, sk)
}

/// One SigV4-signed request the contract sends to a gateway.
pub struct SignedCall<'a> {
    pub method: Method,
    pub path: &'a str,
    pub service: &'a str,
    pub region: &'a str,
    pub headers: &'a [(&'a str, &'a str)],
    pub body: &'a [u8],
}

/// Build an HTTP/2 request signed for `host = localhost:<port>` with NO `Host` header, so the
/// gateway can only verify it if `:authority` is normalized into `Host`.
pub fn signed_h2_request(
    port: u16,
    access_key: &str,
    secret_key: &str,
    call: &SignedCall<'_>,
) -> Request<Full<Bytes>> {
    let host = format!("localhost:{port}");
    call.signed_builder(&host, access_key, secret_key, model::time::now_secs())
        .version(http::Version::HTTP_2)
        .uri(format!("https://{host}{}", call.path))
        .body(Full::new(Bytes::copy_from_slice(call.body)))
        .unwrap()
}

impl SignedCall<'_> {
    /// Set the signed headers only. HTTP/1 sends Host while HTTP/2 uses :authority.
    pub fn signed_builder(
        &self,
        host: &str,
        access_key: &str,
        secret_key: &str,
        signed_at: u64,
    ) -> http::request::Builder {
        let amz_date = model::time::format_amz_date(signed_at);
        let payload_hash = auth::sigv4::sha256_hex(self.body);
        let mut signed: Vec<(&str, &str)> = vec![
            ("host", host),
            ("x-amz-date", &amz_date),
            ("x-amz-content-sha256", &payload_hash),
        ];
        signed.extend_from_slice(self.headers);
        let (path, query) = self.path.split_once('?').unwrap_or((self.path, ""));
        let authorization = auth::sigv4::sign_v4(
            auth::sigv4::SigV4Credentials {
                access_key,
                secret_key,
                region: self.region,
                service: self.service,
            },
            self.method.as_str(),
            path,
            query,
            &signed,
            &amz_date,
            &payload_hash,
        );
        let mut builder = Request::builder()
            .method(self.method.clone())
            .header("x-amz-date", &amz_date)
            .header("x-amz-content-sha256", &payload_hash)
            .header(header::AUTHORIZATION, authorization);
        for (k, v) in self.headers {
            builder = builder.header(*k, *v);
        }
        builder
    }
}

/// Assert the three-part cluster API listener contract (see module docs) against `addr`.
/// `signed` builds a fresh signed request; `verified` decides whether its response proves the
/// signature and authorization succeeded.
pub async fn assert_cluster_api_contract(
    pki: &ClusterTestPki,
    addr: SocketAddr,
    allowed: PeerRole,
    denied: PeerRole,
    signed: impl Fn() -> Request<Full<Bytes>>,
    verified: impl Fn(&Response<Bytes>) -> bool,
) {
    let allowed_client = pki.slot(allowed, "contract-allowed");
    let ok = h2_send(&allowed_client, addr, signed()).await;
    assert!(
        verified(&ok),
        "h2 SigV4 with :authority and no Host must verify; got {} {:?}",
        ok.status(),
        String::from_utf8_lossy(ok.body())
    );

    let mut mismatched = signed();
    mismatched
        .headers_mut()
        .insert(header::HOST, HeaderValue::from_static("attacker.invalid"));
    let bad = h2_send(&allowed_client, addr, mismatched).await;
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST, "Host != :authority");

    let denied_client = pki.slot(denied, "contract-denied");
    let forbidden = h2_send(&denied_client, addr, signed()).await;
    assert_eq!(
        forbidden.status(),
        StatusCode::FORBIDDEN,
        "unauthorized PeerRole"
    );
}

/// Assert the exact correlation fields at the real IAM evaluator, not at the middleware or
/// serializer. The independently logged AuthzRequest field must agree with the ambient span.
pub fn assert_authorizer_request_id(
    capture: &model::log::LogCapture,
    id: &str,
    action: &str,
    resource: Option<&str>,
) {
    use model::log::LogFormat;
    let logs = capture.snapshot();
    let format = LogFormat::current();
    let has = |line: &str, key: &str, value: &str| match format {
        LogFormat::Text => line
            .split_whitespace()
            .any(|word| word == format!("{key}={value}")),
        LogFormat::Json => serde_json::from_str::<serde_json::Value>(line)
            .is_ok_and(|record| record["fields"][key].as_str() == Some(value)),
    };
    let matching: Vec<_> = logs
        .lines()
        .filter(|line| {
            has(line, "authz_request_id", id)
                && has(line, "action", action)
                && resource.is_none_or(|res| has(line, "resource", res))
        })
        .collect();
    assert!(
        !matching.is_empty(),
        "no AuthzRequest evaluation for {id} ({action}): {logs}"
    );
    assert!(
        matching.iter().all(|line| has(line, "request_id", id)),
        "AuthzRequest ID differs from the active gateway span: {matching:?}"
    );
}

/// Emulate only the already-tested minting/forwarding edge boundary; the caller must send the
/// resulting request over a real mTLS connection with an Edge role, not a fabricated extension.
pub fn attach_edge_request_id<B>(request: &mut Request<B>) -> String {
    let id = contracts::RequestId::try_new().unwrap().to_string();
    request
        .headers_mut()
        .insert(contracts::headers::REQUEST_ID, id.parse().unwrap());
    id
}

/// Single-slot budgets make exhaustion deterministic without waiting for a clock tick.
pub fn single_slot_planes() -> crate::PlaneIsolationLimitsWire {
    let budget = Some(crate::PlaneBudgetLimitsWire {
        max_concurrent: Some(1),
        ..Default::default()
    });
    crate::PlaneIsolationLimitsWire {
        preauth: budget,
        control: budget,
        data: budget,
        concurrency_retry_after_secs: Some(3),
    }
}

pub async fn fetch_metrics(addr: SocketAddr) -> String {
    use transport::http_client::{HttpClient, HttpRequest};
    let res = HttpClient::new(Default::default())
        .unwrap()
        .send(HttpRequest::get(format!("http://{addr}/metrics")))
        .await
        .unwrap();
    assert_eq!(res.status, StatusCode::OK);
    res.text().unwrap().to_owned()
}

pub async fn assert_stream_metrics(addr: SocketAddr, plane: &crate::PlaneIsolation) {
    let body = fetch_metrics(addr).await;
    let snapshot = plane.snapshot();
    for (name, s) in [
        ("preauth", snapshot.preauth),
        ("data", snapshot.data),
        ("control", snapshot.control),
    ] {
        assert_eq!(s.inflight, 0);
        assert!(
            s.admitted_total > 0 && s.rejected_concurrency_total > 0,
            "{name}: {s:?}"
        );
        let expected = format!(
            r#"gamja_gateway_plane_admitted_total{{plane="{name}"}} {}"#,
            s.admitted_total
        );
        assert!(
            body.lines().any(|line| line == expected),
            "{expected} missing: {body}"
        );
    }
}

pub fn data_request(
    path: &str,
    body: &[u8],
    host: &str,
    ak: &str,
    sk: &str,
    headers: &[(&str, &str)],
    signed_at: u64,
) -> http::request::Builder {
    SignedCall {
        method: http::Method::POST,
        path,
        service: "rds-data",
        region: "us-east-1",
        headers,
        body,
    }
    .signed_builder(host, ak, sk, signed_at)
    .uri(path)
    .header(http::header::HOST, host)
    .header(http::header::CONTENT_TYPE, "application/json")
}

pub fn execute_body(sql: &str) -> serde_json::Value {
    serde_json::json!({
        "resourceArn": "arn:aws:rds:us-east-1:000000000000:cluster:default",
        "secretArn": "arn:aws:secretsmanager:us-east-1:000000000000:secret:db-cred",
        "database": "postgres",
        "sql": sql,
        "includeResultMetadata": true
    })
}

pub const DATA_API_ALLOW_POLICY: &str = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["rds-data:*","secretsmanager:GetSecretValue"],"Resource":"*"}]}"#;
