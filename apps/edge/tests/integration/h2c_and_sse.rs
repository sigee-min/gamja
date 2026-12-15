#![forbid(unsafe_code)]
#![allow(clippy::expect_used, clippy::unwrap_used)]

use crate::common;
#[path = "h2c_and_sse/sse.rs"]
mod sse;

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use gamja_edge::config::{DownstreamTlsMode, EdgeConfig, UpstreamEndpoints, UpstreamTarget};
use gamja_edge::probes::EdgeMetrics;
use gamja_edge::router::{EdgeRole, RouterConfig};
use gamja_edge::tls::install_rustls_ring_provider;
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoHttpBuilder;
use tokio::net::TcpListener;
use tokio::sync::Notify;

use common::{RunningEdge, free_loopback_addr, send_h1_request};

/// `(method, uri, authorization, expected status, expected upstream tag)`.
type RouteCase<U> = (
    &'static str,
    U,
    Option<String>,
    StatusCode,
    Option<&'static str>,
);

async fn spawn_tagged_backend(
    tag: &'static str,
    shutdown: Arc<Notify>,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind backend");
    let addr = listener.local_addr().expect("addr");
    let handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown.notified() => break,
                (tcp, _) = streaming::net::accept_resilient(&listener) => {
                    tokio::spawn(async move {
                        let io = TokioIo::new(tcp);
                        let svc = service_fn(move |req: Request<Incoming>| async move {
                            let uri = req.uri().to_string();
                            let resp = Response::builder()
                                .status(StatusCode::OK)
                                .header("x-upstream-tag", tag)
                                .header("x-received-uri", uri)
                                .body(Full::new(Bytes::from_static(tag.as_bytes())))
                                .expect("resp");
                            Ok::<_, Infallible>(resp)
                        });
                        let _ = AutoHttpBuilder::new(TokioExecutor::new())
                            .serve_connection(io, svc)
                            .await;
                    });
                }
            }
        }
    });
    (addr, handle)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn loopback_dispatch_covers_all_data_and_control_upstreams() {
    install_rustls_ring_provider();
    let shutdown = Arc::new(Notify::new());

    let (admin_a, h1) = spawn_tagged_backend("console-admin", Arc::clone(&shutdown)).await;
    let (user_a, h2) = spawn_tagged_backend("console-user", Arc::clone(&shutdown)).await;
    let (id_a, h3) = spawn_tagged_backend("id-vault", Arc::clone(&shutdown)).await;
    let (s3_a, h4) = spawn_tagged_backend("gw-s3", Arc::clone(&shutdown)).await;
    let (reg_a, h5) = spawn_tagged_backend("gw-registry", Arc::clone(&shutdown)).await;
    let (dav_a, h6) = spawn_tagged_backend("gw-webdav", Arc::clone(&shutdown)).await;
    let (tbl_a, h7) = spawn_tagged_backend("gw-table", Arc::clone(&shutdown)).await;
    let (sqs_a, h8) = spawn_tagged_backend("gw-sqs", Arc::clone(&shutdown)).await;
    let (fn_a, h9) = spawn_tagged_backend("gw-function", Arc::clone(&shutdown)).await;
    let (rdb_a, h10) = spawn_tagged_backend("gw-rdb", Arc::clone(&shutdown)).await;
    let (kv_a, h11) = spawn_tagged_backend("gw-kvstore", Arc::clone(&shutdown)).await;
    let (rdbm_a, h12) = spawn_tagged_backend("gw-rdb-mgmt", Arc::clone(&shutdown)).await;

    let upstreams = UpstreamEndpoints {
        admin_console: UpstreamTarget::new(admin_a.to_string(), "localhost"),
        user_console: UpstreamTarget::new(user_a.to_string(), "localhost"),
        id_vault: UpstreamTarget::new(id_a.to_string(), "localhost"),
        gw_s3: UpstreamTarget::new(s3_a.to_string(), "localhost"),
        gw_registry: UpstreamTarget::new(reg_a.to_string(), "localhost"),
        gw_webdav: UpstreamTarget::new(dav_a.to_string(), "localhost"),
        gw_table: UpstreamTarget::new(tbl_a.to_string(), "localhost"),
        gw_sqs: UpstreamTarget::new(sqs_a.to_string(), "localhost"),
        gw_function: UpstreamTarget::new(fn_a.to_string(), "localhost"),
        gw_rdb: UpstreamTarget::new(rdb_a.to_string(), "localhost"),
        gw_kvstore: Some(UpstreamTarget::new(kv_a.to_string(), "localhost")),
        gw_rdb_mgmt: Some(UpstreamTarget::new(rdbm_a.to_string(), "localhost")),
    };

    // Data role edge
    let mut data_cfg = EdgeConfig::for_role(EdgeRole::Data);
    data_cfg.bind = free_loopback_addr();
    data_cfg.metrics_bind = None;
    data_cfg.downstream_tls = DownstreamTlsMode::Plaintext;
    data_cfg.upstream_tls = false;
    data_cfg.upstreams = upstreams.clone();
    let data_edge = RunningEdge::start(data_cfg, None, EdgeMetrics::new(true, None)).await;

    let sigv4 = |s: &str| {
        format!(
            "AWS4-HMAC-SHA256 Credential=AKIA/20261209/us-east-1/{s}/aws4_request, SignedHeaders=host, Signature=ab"
        )
    };
    let data_cases: &[(&str, &str, Option<String>, &str)] = &[
        ("GET", "/bucket/obj", None, "gw-s3"),
        ("GET", "/v2/repo/manifests/latest", None, "gw-registry"),
        ("GET", "/dav/docs/", None, "gw-webdav"),
        ("POST", "/", Some(sigv4("dynamodb")), "gw-table"),
        ("POST", "/", Some(sigv4("sqs")), "gw-sqs"),
        ("POST", "/", Some(sigv4("lambda")), "gw-function"),
        ("POST", "/Execute", None, "gw-rdb"),
        ("POST", "/v1/pki/issue/web", Some(sigv4("pki")), "id-vault"),
        ("POST", "/v1/ssh/sign/ops", Some(sigv4("ssh")), "id-vault"),
        ("GET", "/console/api/user/profile", None, "console-user"),
    ];
    for (method, uri, auth, expected_tag) in data_cases {
        let mut b = Request::builder()
            .method(*method)
            .uri(*uri)
            .header(header::HOST, "edge.gamja.local");
        if let Some(a) = auth {
            b = b.header(header::AUTHORIZATION, a.as_str());
        }
        let resp = send_h1_request(data_edge.addr, b.body(Empty::<Bytes>::new()).unwrap()).await;
        assert_eq!(resp.status(), StatusCode::OK, "data {method} {uri}");
        assert_eq!(
            resp.headers()["x-upstream-tag"].to_str().unwrap(),
            *expected_tag
        );
        let _ = resp.into_body().collect().await;
    }

    // Presigned URI with percent-encoded key/credential routes to gw-s3 and forwards URI verbatim.
    let presign_uri = "/bucket/obj?%58-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIA%2F20261209/us-east-1%2Fs3/aws4_request";
    let presign_req = Request::builder()
        .method(Method::GET)
        .uri(presign_uri)
        .header(header::HOST, "edge.gamja.local")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let presign_resp = send_h1_request(data_edge.addr, presign_req).await;
    assert_eq!(presign_resp.status(), StatusCode::OK);
    assert_eq!(presign_resp.headers()["x-upstream-tag"], "gw-s3");
    assert_eq!(presign_resp.headers()["x-received-uri"], presign_uri);
    let _ = presign_resp.into_body().collect().await;

    // #647: path-style S3 object keys that spell a control-route or id-vault prefix stay on
    // gw-s3 when signed or presigned for `s3`; the same paths unsigned are control-only.
    let presign_q = "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIA%2F20261209%2Fus-east-1%2Fs3%2Faws4_request";
    let overlap: &[RouteCase<String>] = &[
        (
            "PUT",
            "/console/api/admin/obj".into(),
            Some(sigv4("s3")),
            StatusCode::OK,
            Some("gw-s3"),
        ),
        (
            "GET",
            format!("/console/api/admin/obj?{presign_q}"),
            None,
            StatusCode::OK,
            Some("gw-s3"),
        ),
        (
            "PUT",
            "/v1/sys/init".into(),
            Some(sigv4("s3")),
            StatusCode::OK,
            Some("gw-s3"),
        ),
        (
            "GET",
            format!("/scim/v2/Users?{presign_q}"),
            None,
            StatusCode::OK,
            Some("gw-s3"),
        ),
        (
            "PUT",
            "/v1/secret/data/k".into(),
            Some(sigv4("s3")),
            StatusCode::OK,
            Some("gw-s3"),
        ),
        (
            "GET",
            "/console/api/admin/obj".into(),
            None,
            StatusCode::NOT_FOUND,
            None,
        ),
        (
            "GET",
            "/scim/v2/Users".into(),
            None,
            StatusCode::NOT_FOUND,
            None,
        ),
        (
            "POST",
            "/v1/sys/init".into(),
            None,
            StatusCode::NOT_FOUND,
            None,
        ),
        (
            "GET",
            "/v1/idp/users".into(),
            None,
            StatusCode::NOT_FOUND,
            None,
        ),
    ];
    for (method, uri, auth, status, tag) in overlap {
        let mut b = Request::builder()
            .method(*method)
            .uri(uri.as_str())
            .header(header::HOST, "edge.gamja.local");
        if let Some(a) = auth {
            b = b.header(header::AUTHORIZATION, a.as_str());
        }
        let resp = send_h1_request(data_edge.addr, b.body(Empty::<Bytes>::new()).unwrap()).await;
        assert_eq!(resp.status(), *status, "data overlap {method} {uri}");
        assert_eq!(
            resp.headers()
                .get("x-upstream-tag")
                .map(|v| v.to_str().unwrap()),
            *tag,
            "data overlap {method} {uri}"
        );
        let _ = resp.into_body().collect().await;
    }

    // Control role edge
    let mut ctrl_cfg = EdgeConfig::for_role(EdgeRole::Control);
    ctrl_cfg.bind = free_loopback_addr();
    ctrl_cfg.metrics_bind = None;
    ctrl_cfg.downstream_tls = DownstreamTlsMode::Plaintext;
    ctrl_cfg.upstream_tls = false;
    ctrl_cfg.router = RouterConfig {
        kvstore_enabled: true,
        rdb_mgmt_enabled: true,
        ..RouterConfig::unified_default()
    };
    ctrl_cfg.upstreams = upstreams.clone();
    // Restricted entry point: id-vault management is dialed only for allowlisted clients.
    ctrl_cfg.id_vault_admin_cidrs = vec!["127.0.0.0/8".parse().unwrap()];
    let ctrl_edge = RunningEdge::start(ctrl_cfg, None, EdgeMetrics::new(true, None)).await;

    let ctrl_cases: &[(&str, &str, Option<String>, &str)] = &[
        ("GET", "/console/api/snapshot", None, "console-admin"),
        ("GET", "/scim/v2/Users", None, "console-admin"),
        ("GET", "/v1/sys/seal-status", Some(sigv4("sts")), "id-vault"),
        ("POST", "/v1/idp/users", None, "id-vault"),
        ("POST", "/", Some(sigv4("iam")), "id-vault"),
        ("GET", "/v1/kvstore/clusters", None, "gw-kvstore"),
        ("POST", "/", Some(sigv4("rds")), "gw-rdb-mgmt"),
    ];
    for (method, uri, auth, expected_tag) in ctrl_cases {
        let mut b = Request::builder()
            .method(*method)
            .uri(*uri)
            .header(header::HOST, "edge.gamja.local");
        if let Some(a) = auth {
            b = b.header(header::AUTHORIZATION, a.as_str());
        }
        let resp = send_h1_request(ctrl_edge.addr, b.body(Empty::<Bytes>::new()).unwrap()).await;
        assert_eq!(resp.status(), StatusCode::OK, "ctrl {method} {uri}");
        assert_eq!(
            resp.headers()["x-upstream-tag"].to_str().unwrap(),
            *expected_tag
        );
        let _ = resp.into_body().collect().await;
    }

    // A control edge behind the public ingress keeps the default (empty) id-vault admin entry
    // point and no client restriction. It serves the Admin Console and SCIM and rejects
    // id-vault management routes without dialing gamja-id. The disabled KVStore path
    // rejects an IAM-scoped request during routing, before the id-vault CIDR check.
    let mut public_cfg = EdgeConfig::for_role(EdgeRole::Control);
    public_cfg.bind = free_loopback_addr();
    public_cfg.metrics_bind = None;
    public_cfg.downstream_tls = DownstreamTlsMode::Plaintext;
    public_cfg.upstream_tls = false;
    public_cfg.router = RouterConfig {
        admin_console_host: Some("admin.gamja.local".into()),
        ..RouterConfig::unified_default()
    };
    public_cfg.upstreams = upstreams;
    let public_edge = RunningEdge::start(public_cfg, None, EdgeMetrics::new(true, None)).await;
    let (admin, edge) = ("admin.gamja.local", "edge.gamja.local");
    let public_cases: &[(&str, RouteCase<&str>)] = &[
        (
            admin,
            (
                "GET",
                "/console/api/snapshot",
                None,
                StatusCode::OK,
                Some("console-admin"),
            ),
        ),
        (
            admin,
            (
                "POST",
                "/scim/v2/Users",
                None,
                StatusCode::OK,
                Some("console-admin"),
            ),
        ),
        (
            edge,
            (
                "GET",
                "/auth/scim/v2/Users",
                None,
                StatusCode::OK,
                Some("console-admin"),
            ),
        ),
        (
            admin,
            ("POST", "/v1/sys/init", None, StatusCode::FORBIDDEN, None),
        ),
        (
            admin,
            (
                "GET",
                "/v1/sys/seal-status",
                Some(sigv4("sts")),
                StatusCode::FORBIDDEN,
                None,
            ),
        ),
        (
            admin,
            ("POST", "/v1/idp/users", None, StatusCode::FORBIDDEN, None),
        ),
        (
            edge,
            ("POST", "/v1/idp/tenants", None, StatusCode::FORBIDDEN, None),
        ),
        (
            edge,
            ("POST", "/", Some(sigv4("iam")), StatusCode::FORBIDDEN, None),
        ),
        (
            edge,
            (
                "POST",
                "/v1/kvstore/x",
                Some(sigv4("iam")),
                StatusCode::NOT_FOUND,
                None,
            ),
        ),
    ];
    for (host, (method, uri, auth, status, tag)) in public_cases {
        let mut b = Request::builder()
            .method(*method)
            .uri(*uri)
            .header(header::HOST, *host);
        if let Some(a) = auth {
            b = b.header(header::AUTHORIZATION, a.as_str());
        }
        let resp = send_h1_request(public_edge.addr, b.body(Empty::<Bytes>::new()).unwrap()).await;
        assert_eq!(resp.status(), *status, "public ctrl {host} {method} {uri}");
        assert_eq!(
            resp.headers()
                .get("x-upstream-tag")
                .map(|v| v.to_str().unwrap()),
            *tag,
            "public ctrl {host} {method} {uri}"
        );
        let _ = resp.into_body().collect().await;
    }

    data_edge.stop();
    ctrl_edge.stop();
    public_edge.stop();
    shutdown.notify_waiters();
    for h in [h1, h2, h3, h4, h5, h6, h7, h8, h9, h10, h11, h12] {
        let _ = h.await;
    }
}
