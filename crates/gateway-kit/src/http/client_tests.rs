use super::*;
use crate::http::{HttpServerConfig, serve_http_mtls};
use arc_swap::ArcSwap;
use pki::{PeerRole, test_support::TestPki};
use std::{net::SocketAddr, sync::Arc};
use tokio::{net::TcpListener, sync::watch};

/// Echo `node_id|version|host-header-present` of the verified client principal.
async fn spawn_echo(tls: ClusterTlsSlot) -> (SocketAddr, watch::Sender<bool>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, stopping) = watch::channel(false);
    let cfg = HttpServerConfig::api(8, Duration::from_secs(2), Duration::from_secs(1))
        .with_allowed_roles(vec![PeerRole::GatewayFunction]);
    tokio::spawn(serve_http_mtls(
        listener,
        tls,
        cfg,
        stopping,
        |req, principal, _| async move {
            let body = format!("{}|{:?}", principal.node_id, req.version());
            Response::new(Full::new(Bytes::from(body)))
        },
    ));
    (addr, stop)
}

async fn get(client: &ClusterHttpClient, addr: SocketAddr) -> Result<String> {
    let uri: Uri = format!("https://localhost:{}/probe", addr.port())
        .parse()
        .unwrap();
    let resp = client
        .send(Request::get(uri).body(Full::new(Bytes::new())).unwrap())
        .await?;
    assert_eq!(resp.status(), 200);
    Ok(String::from_utf8(resp.into_body().to_vec()).unwrap())
}

#[tokio::test]
async fn client_negotiates_h2_and_presents_rotated_leaf_on_new_connections() {
    let pki = TestPki::generate("gateway-kit-client-test").unwrap();
    let server: ClusterTlsSlot = Arc::new(ArcSwap::from_pointee(
        pki.cluster_http_tls(PeerRole::GatewayTable, "gw-table-1")
            .unwrap(),
    ));
    let (addr_a, _stop_a) = spawn_echo(Arc::clone(&server)).await;
    let (addr_b, _stop_b) = spawn_echo(server).await;

    let caller: ClusterTlsSlot = Arc::new(ArcSwap::from_pointee(
        pki.cluster_http_tls(PeerRole::GatewayFunction, "fn-gen1")
            .unwrap(),
    ));
    let client = ClusterHttpClient::new(
        Some(Arc::clone(&caller)),
        ClusterHttpClientConfig::default(),
    );
    assert_eq!(get(&client, addr_a).await.unwrap(), "fn-gen1|HTTP/2.0");

    // Rotation swaps the shared slot in place; the client is not rebuilt.
    caller.store(Arc::new(
        pki.cluster_http_tls(PeerRole::GatewayFunction, "fn-gen2")
            .unwrap(),
    ));
    // A new connection (new origin) presents the rotated leaf.
    assert_eq!(get(&client, addr_b).await.unwrap(), "fn-gen2|HTTP/2.0");

    // A peer whose role is not allowlisted is rejected with 403 by the listener.
    let rogue = ClusterHttpClient::new(
        Some(Arc::new(ArcSwap::from_pointee(
            pki.cluster_http_tls(PeerRole::Agent, "agent-1").unwrap(),
        ))),
        ClusterHttpClientConfig::default(),
    );
    let uri: Uri = format!("https://localhost:{}/probe", addr_b.port())
        .parse()
        .unwrap();
    let resp = rogue
        .send(Request::get(uri).body(Full::new(Bytes::new())).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), 403);
}

#[tokio::test]
async fn client_rejects_peer_from_foreign_cluster_ca() {
    let pki = TestPki::generate("gateway-kit-client-test").unwrap();
    let foreign = TestPki::generate("gateway-kit-client-foreign").unwrap();
    let server: ClusterTlsSlot = Arc::new(ArcSwap::from_pointee(
        foreign
            .cluster_http_tls(PeerRole::GatewayTable, "gw-table-x")
            .unwrap(),
    ));
    let (addr, _stop) = spawn_echo(server).await;
    let caller = Arc::new(ArcSwap::from_pointee(
        pki.cluster_http_tls(PeerRole::GatewayFunction, "fn-1")
            .unwrap(),
    ));
    let client = ClusterHttpClient::new(Some(caller), ClusterHttpClientConfig::default());
    assert!(get(&client, addr).await.is_err());
}

#[test]
fn endpoint_policy_fails_closed() {
    let uri = |s: &str| s.parse::<Uri>().unwrap();
    // Runtime mTLS (`Some(true)`): HTTPS only.
    assert!(validate_cluster_endpoint(&uri("https://gamja-gw-table:8000/"), Some(true)).is_ok());
    assert!(validate_cluster_endpoint(&uri("http://gamja-gw-table:8000/"), Some(true)).is_err());
    assert!(validate_cluster_endpoint(&uri("http://127.0.0.1:8000/"), Some(true)).is_err());
    assert!(validate_cluster_endpoint(&uri("http://[::1]:8000/"), Some(true)).is_err());

    // Runtime plaintext (`Some(false)`): loopback IP literals only.
    assert!(validate_cluster_endpoint(&uri("https://gamja-gw-table:8000/"), Some(false)).is_err());
    assert!(validate_cluster_endpoint(&uri("http://gamja-gw-table:8000/"), Some(false)).is_err());
    assert!(validate_cluster_endpoint(&uri("http://localhost:8000/"), Some(false)).is_err());
    assert!(validate_cluster_endpoint(&uri("http://10.0.0.1:8000/"), Some(false)).is_err());
    assert!(validate_cluster_endpoint(&uri("http://0.0.0.0:8000/"), Some(false)).is_err());
    assert!(validate_cluster_endpoint(&uri("http://[::]:8000/"), Some(false)).is_err());
    assert!(
        validate_cluster_endpoint(&uri("http://[::ffff:127.0.0.1]:8000/"), Some(false)).is_err()
    );
    assert!(validate_cluster_endpoint(&uri("http://user@127.0.0.1:8000/"), Some(false)).is_err());
    assert!(validate_cluster_endpoint(&uri("http://127.0.0.1:8000/"), Some(false)).is_ok());
    assert!(validate_cluster_endpoint(&uri("http://127.0.0.2:8000/"), Some(false)).is_ok());
    assert!(validate_cluster_endpoint(&uri("http://[::1]:8000/"), Some(false)).is_ok());

    // Static config validation (`None`): HTTPS or loopback IP HTTP only.
    assert!(validate_cluster_endpoint(&uri("https://kms.example:8080/"), None).is_ok());
    assert!(validate_cluster_endpoint(&uri("http://127.0.0.1:8080/"), None).is_ok());
    assert!(validate_cluster_endpoint(&uri("http://[::1]:8080/"), None).is_ok());
    assert!(validate_cluster_endpoint(&uri("http://kms.example:8080/"), None).is_err());
    assert!(validate_cluster_endpoint(&uri("http://localhost:8080/"), None).is_err());
    assert!(validate_cluster_endpoint(&uri("http://10.0.0.1:8080/"), None).is_err());
    assert!(validate_cluster_endpoint(&uri("http://[::ffff:127.0.0.1]:8080/"), None).is_err());
    assert!(validate_cluster_endpoint(&uri("ftp://127.0.0.1:8080/"), None).is_err());

    // Raw URL parsing + validation rejects userinfo, fragments, and non-loopback HTTP.
    assert!(parse_and_validate_cluster_endpoint("http://127.0.0.1:8080", None).is_ok());
    assert!(parse_and_validate_cluster_endpoint("https://kms.example:8080", None).is_ok());
    assert!(parse_and_validate_cluster_endpoint("http://kms.example:8080", None).is_err());
    assert!(
        parse_and_validate_cluster_endpoint("http://127.0.0.1@kms.example:8080", None).is_err()
    );
    assert!(parse_and_validate_cluster_endpoint("http://127.0.0.1:8080#frag", None).is_err());
}

#[tokio::test]
async fn connector_and_client_reject_remote_plaintext_without_connecting() {
    use tower::Service;

    let client = ClusterHttpClient::new(None, ClusterHttpClientConfig::default());
    let mut connector = ClusterConnector {
        tls: None,
        connect_timeout: Duration::from_secs(1),
    };
    for bad in [
        "http://kms.example:8080/",
        "http://10.0.0.1:8080/",
        "http://localhost:8080/",
        "http://[::ffff:127.0.0.1]:8080/",
    ] {
        let req = transport::http_client::HttpRequest::new(http::Method::POST, bad);
        let err = client
            .send_signed(req)
            .await
            .expect_err("non-loopback HTTP must fail closed before dialing");
        assert!(
            matches!(err, Error::InvalidArgument(_)),
            "expected InvalidArgument for {bad}, got {err:?}"
        );

        let uri: Uri = bad.parse().unwrap();
        let conn_err = connector
            .call(uri)
            .await
            .err()
            .unwrap_or_else(|| panic!("ClusterConnector must reject {bad} at connection time"));
        assert!(
            conn_err.to_string().contains("loopback-only"),
            "unexpected connector error for {bad}: {conn_err}"
        );
    }
}
