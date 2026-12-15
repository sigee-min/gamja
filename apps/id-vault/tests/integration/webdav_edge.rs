//! Live `gamja-edge` (`PeerRole::Edge`) -> `gw-webdav` cluster HTTP/2 + mTLS hop: WebDAV
//! `PUT`/`GET`/`PROPFIND`/`PROPPATCH` sent over h2c with only `:authority` must pass the gateway's Host,
//! Origin and CSRF checks exactly as over HTTP/1.1. The same dedicated public WebDAV host routes
//! login, DAV credential issuance and static-key CRUD to the real (sealed) gamja-id listener.

#![allow(clippy::unwrap_used, clippy::expect_used)]

// This cross-binary test belongs to the credential authority, so WebDAV
// can never link the vault, even in its test dependency graph.
use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::Bytes;
use contracts::{
    containers::{Container, Create, Directory, Kind as ContainerKind},
    table::PlatformTableClient,
    test_support::{MemFiles, MemTable},
};
use gamja_edge::{
    config::UpstreamTarget,
    router::{EdgeRole, RouterConfig},
    test_support::EdgeUnderTest,
};
use gamja_gw_webdav::{WebdavGatewayConfig, WebdavGatewayNode, config::BootstrapSettings};
use gamja_id::{IdVaultNode, NodePhase, config::IdVaultAppConfig};
use gateway_kit::http::test_support::ClusterTestPki;
use http::{Method, Request, StatusCode, Version};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http2::SendRequest;
use model::{DatasetId, Error, Result};
use pki::PeerRole;
use serde_json::{Value, json};
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use transport::{
    CatalogServices, FilesServices, MultiplexServices, ServerConfig, TableServices,
    bootstrap::write_pki_files_atomic, probe_loopback, start_multiplex_tls,
};
use xmltree::Element;

const DAV_HOST: &str = "dav.gamja.test";
const ORIGIN: &str = "https://dav.gamja.test";
const ADMIN_PW: &str = "Webdav-Edge-Pass-1234!";

/// Test-only directory exposing the one pre-existing share exercised through DAV.
struct DavShareCatalog(Container);

impl Directory for DavShareCatalog {
    fn containers(&self, kind: ContainerKind) -> Result<Vec<Container>> {
        Ok(if kind == self.0.kind {
            vec![self.0.clone()]
        } else {
            Vec::new()
        })
    }

    fn create(&self, _: Create) -> Result<Container> {
        Err(Error::Unauthorized)
    }

    fn delete(&self, _: ContainerKind, _: &str, _: u64) -> Result<()> {
        Err(Error::Unauthorized)
    }

    fn enter(&self, dataset: DatasetId) -> Result<Box<dyn Send + Sync>> {
        if dataset == DatasetId(self.0.dataset) {
            Ok(Box::new(()))
        } else {
            Err(Error::NotFound)
        }
    }
}

struct Session {
    cookie: String,
    csrf: String,
}

impl Session {
    fn request(&self, method: &[u8], path: &str, body: Bytes) -> Request<Full<Bytes>> {
        let mut req = public_request(method, path, body);
        req.headers_mut()
            .insert("cookie", self.cookie.parse().unwrap());
        req.headers_mut()
            .insert("x-csrf-token", self.csrf.parse().unwrap());
        req
    }
}

fn public_request(method: &[u8], path: &str, body: Bytes) -> Request<Full<Bytes>> {
    Request::builder()
        .method(Method::from_bytes(method).unwrap())
        .version(Version::HTTP_2)
        .uri(format!("http://{DAV_HOST}{path}"))
        .header("x-forwarded-proto", "https")
        .header("origin", ORIGIN)
        .body(Full::new(body))
        .unwrap()
}

fn json_body(value: Value) -> Bytes {
    Bytes::from(serde_json::to_vec(&value).unwrap())
}

fn with_json_content_type(mut req: Request<Full<Bytes>>) -> Request<Full<Bytes>> {
    req.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/json"),
    );
    req
}

async fn login(sender: &mut SendRequest<Full<Bytes>>) -> Session {
    let req = || {
        with_json_content_type(public_request(
            b"POST",
            "/auth/local/login",
            json_body(json!({"username": "admin", "password": ADMIN_PW})),
        ))
    };
    let mut wrong_origin = req();
    wrong_origin.headers_mut().insert(
        http::header::ORIGIN,
        http::HeaderValue::from_static("https://console.gamja.test"),
    );
    assert_eq!(send(sender, wrong_origin).await.0, StatusCode::UNAUTHORIZED);
    let res = sender.send_request(req()).await.unwrap();
    assert_eq!(res.version(), Version::HTTP_2);
    assert_eq!(res.status(), StatusCode::OK);
    let cookie = res.headers()["set-cookie"].to_str().unwrap();
    assert!(cookie.starts_with("gamja_session="));
    for attribute in ["HttpOnly", "Secure", "Path=/", "SameSite=Strict"] {
        assert!(
            cookie.split("; ").any(|part| part == attribute),
            "{attribute}"
        );
    }
    assert!(
        !cookie.contains("Domain="),
        "session cookie must be host-only"
    );
    let cookie = cookie.split(';').next().unwrap().to_owned();
    let body: Value =
        serde_json::from_slice(&res.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(
        cookie,
        format!("gamja_session={}", body["cookie"].as_str().unwrap())
    );
    Session {
        cookie,
        csrf: body["csrf_token"].as_str().unwrap().to_owned(),
    }
}

async fn issue_dav_credential(sender: &mut SendRequest<Full<Bytes>>, session: &Session) -> String {
    let request = || session.request(b"POST", "/auth/dav/credentials", Bytes::new());
    let mut no_csrf = request();
    no_csrf.headers_mut().remove("x-csrf-token");
    assert_eq!(send(sender, no_csrf).await.0, StatusCode::UNAUTHORIZED);
    let (status, body) = send(sender, request()).await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    let dav: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(dav["username"], "oidc");
    let password = dav["password"].as_str().unwrap();
    assert!(password.starts_with("dav1_"));
    format!("Basic {}", STANDARD.encode(format!("oidc:{password}")))
}

async fn assert_static_key_crud(sender: &mut SendRequest<Full<Bytes>>, session: &Session) {
    let path = "/auth/v1/static-keys";
    let create = json!({
        "name": "dav-edge-ci",
        "description": "dedicated WebDAV host",
        "policy_json": r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::edge-bucket/*"}]}"#
    });
    let (status, body) = send(
        sender,
        with_json_content_type(session.request(b"POST", path, json_body(create))),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body:?}");
    let created: Value = serde_json::from_slice(&body).unwrap();
    let key = created["access_key"].as_str().unwrap();
    assert!(auth::static_key::is_static_access_key(key));
    let (status, body) = send(sender, session.request(b"GET", path, Bytes::new())).await;
    assert_eq!(status, StatusCode::OK);
    let listed: Value = serde_json::from_slice(&body).unwrap();
    assert!(
        listed["static_keys"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["access_key"] == key)
    );

    let key_path = format!("{path}/{key}");
    let disabled = json_body(json!({"disabled": true}));
    let (status, body) = send(
        sender,
        with_json_content_type(session.request(b"PATCH", &key_path, disabled)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    let patched: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(patched["disabled"], true);
    assert_eq!(
        send(sender, session.request(b"DELETE", &key_path, Bytes::new()))
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    let (status, body) = send(sender, session.request(b"GET", path, Bytes::new())).await;
    assert_eq!(status, StatusCode::OK);
    let listed: Value = serde_json::from_slice(&body).unwrap();
    let entry = listed["static_keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["access_key"] == key)
        .unwrap();
    assert_eq!(entry["revoked"], true);
}

async fn send(
    sender: &mut SendRequest<Full<Bytes>>,
    req: Request<Full<Bytes>>,
) -> (StatusCode, Bytes) {
    let res = sender.send_request(req).await.unwrap();
    assert_eq!(res.version(), Version::HTTP_2);
    let status = res.status();
    (status, res.into_body().collect().await.unwrap().to_bytes())
}

async fn assert_proppatch_multistatus(sender: &mut SendRequest<Full<Bytes>>, session: &Session) {
    let patch = |xml: &'static str| {
        let mut req = session.request(
            b"PROPPATCH",
            "/dav/docs/edge.txt",
            Bytes::from_static(xml.as_bytes()),
        );
        req.headers_mut().insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/xml"),
        );
        req
    };

    // Seed a property so the following multi-property patch removes an existing value.
    let (status, body) = send(
        sender,
        patch(
            r#"<D:propertyupdate xmlns:D="DAV:" xmlns:x="urn:test">
          <D:set><D:prop><x:obsolete>old</x:obsolete></D:prop></D:set>
        </D:propertyupdate>"#,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::MULTI_STATUS, "{body:?}");
    assert!(String::from_utf8_lossy(&body).contains("200 OK"));

    let (status, body) = send(
        sender,
        patch(r#"<D:propertyupdate xmlns:D="DAV:" xmlns:x="urn:test">
          <D:set><D:prop><x:author format="rich">gamja<x:display lang="en">Gamja Storage</x:display></x:author></D:prop></D:set>
          <D:remove><D:prop><x:obsolete/></D:prop></D:remove>
        </D:propertyupdate>"#),
    )
    .await;
    assert_eq!(status, StatusCode::MULTI_STATUS, "{body:?}");
    let multistatus = Element::parse(body.as_ref()).unwrap();
    assert_eq!(multistatus.name, "multistatus");
    assert_eq!(multistatus.namespace.as_deref(), Some("DAV:"));
    let response = multistatus.get_child(("response", "DAV:")).unwrap();
    let propstat = response.get_child(("propstat", "DAV:")).unwrap();
    let status = propstat.get_child(("status", "DAV:")).unwrap();
    assert_eq!(status.get_text().as_deref(), Some("HTTP/1.1 200 OK"));
    let prop = propstat.get_child(("prop", "DAV:")).unwrap();
    assert_eq!(
        prop.children
            .iter()
            .filter_map(|node| node.as_element())
            .count(),
        2
    );
    let author = prop.get_child(("author", "urn:test")).unwrap();
    assert_eq!(
        author.attributes.get("format").map(String::as_str),
        Some("rich")
    );
    assert_eq!(author.get_text().as_deref(), Some("gamja"));
    let display = author.get_child(("display", "urn:test")).unwrap();
    assert_eq!(
        display.attributes.get("lang").map(String::as_str),
        Some("en")
    );
    assert_eq!(display.get_text().as_deref(), Some("Gamja Storage"));
    let obsolete = prop.get_child(("obsolete", "urn:test")).unwrap();
    assert!(obsolete.children.is_empty());
    assert!(obsolete.attributes.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn edge_h2_webdav_propfind_proppatch_put_get_through_live_edge() -> Result<()> {
    let share = Container {
        kind: ContainerKind::Share,
        name: "docs".into(),
        id: "docs".into(),
        dataset: 32,
        revision: 1,
        slot: 1,
        read_only: false,
        creation_token: None,
    };
    let files = Arc::new(
        MemFiles::new(32)
            .with_export_id([0x55; 16])
            .with_write_batch_limit(None),
    );
    let mem_tables = Arc::new(MemTable::new());
    let mut seed_cfg = auth::Config::new(ORIGIN)?;
    seed_cfg.providers.bootstrap_admin_password = Some(ADMIN_PW.to_owned().into());
    let seed_auth = auth::Authority::new(
        PlatformTableClient::from_unified(Arc::clone(&mem_tables)),
        seed_cfg,
    )
    .await?;
    // Seed only the platform auth state, as console bootstrap does in production.
    // Login and all credential mutations below must pass through the actual edge.
    seed_auth.quiesce(Duration::from_secs(2)).await?;
    let svcs = MultiplexServices::default()
        .with_files(FilesServices::new().with_dataset(DatasetId(32), files))
        .with_table(
            TableServices::new(mem_tables.clone())
                .with_directory(mem_tables.clone())
                .with_platform_ensure(mem_tables),
        )
        .with_catalog(CatalogServices::new(Arc::new(DavShareCatalog(share))));
    let pki = ClusterTestPki::new();
    let dir = tempfile::tempdir().map_err(Error::backend)?;
    let ca = pki.ca_pem().as_bytes();
    let (srv_cert, srv_key) = pki.leaf(PeerRole::Agent, "agent-1");
    let (gw_cert, gw_key) = pki.leaf(PeerRole::GatewayWebdav, "gw-webdav-1");
    let (id_cert, id_key) = pki.leaf(PeerRole::IdVault, "id-vault-1");
    let gw_tls_dir = dir.path().join("gw-tls");
    let id_tls_dir = dir.path().join("id-tls");
    write_pki_files_atomic(&gw_tls_dir, ca, gw_cert.as_bytes(), gw_key.as_bytes())?;
    write_pki_files_atomic(&id_tls_dir, ca, id_cert.as_bytes(), id_key.as_bytes())?;
    let agent = start_multiplex_tls(
        ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        svcs,
        srv_cert.as_bytes(),
        srv_key.as_bytes(),
        ca,
    )?;
    // The gateway trusts `X-Forwarded-*` only because the edge dials it as a verified
    // `PeerRole::Edge` mTLS peer (no proxy IP/CIDR trust); the h2c client plays the ingress.
    let gw = WebdavGatewayNode::start(WebdavGatewayConfig {
        base: gateway_kit::BaseConfig {
            metrics_bind: None,
            bootstrap: Some(BootstrapSettings {
                controller_seeds: vec![],
                join_token: None,
                pki_dir: None,
                node_id: None,
                agent_addr: Some(agent.address().to_string()),
                tls_dir: Some(gw_tls_dir),
                cert_dns: Vec::new(),
                cert_ips: Vec::new(),
            }),
            ..gateway_kit::BaseConfig::with_bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        },
        public_origin: ORIGIN.into(),
        ..WebdavGatewayConfig::default()
    })
    .await?;

    let id = IdVaultNode::start(IdVaultAppConfig {
        base: gateway_kit::BaseConfig {
            metrics_bind: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
            bootstrap: Some(BootstrapSettings {
                agent_addr: Some(agent.address().to_string()),
                tls_dir: Some(id_tls_dir),
                ..BootstrapSettings::default()
            }),
            ..gateway_kit::BaseConfig::with_bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        },
        public_origin: ORIGIN.into(),
        ..IdVaultAppConfig::default()
    })
    .await?;
    tokio::time::timeout(Duration::from_secs(20), async {
        while id.phase() == NodePhase::Bootstrapping {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("gamja-id authority must initialize");
    assert_eq!(id.phase(), NodePhase::Sealed, "no auto-unseal configured");
    // Compose's probe client checks the same endpoint used by Helm readiness. It must
    // admit this sealed manual deployment before public-host auth and DAV traffic.
    probe_loopback(&format!(
        "http://{}/readyz",
        id.metrics_addr().expect("metrics listener")
    ))?;

    let gw_addr = gw.webdav_addr().to_string();
    let id_addr = id.http_addr().to_string();
    let edge = EdgeUnderTest::start_with_router(
        EdgeRole::Data,
        pki.slot(PeerRole::Edge, "edge-1"),
        RouterConfig {
            webdav_host: Some(DAV_HOST.into()),
            ..RouterConfig::unified_default()
        },
        |up| {
            up.gw_webdav = UpstreamTarget::new(gw_addr, "localhost");
            up.id_vault = UpstreamTarget::new(id_addr, "localhost");
        },
    )
    .await;
    let mut sender = edge.h2c::<Full<Bytes>>().await;
    let session = login(&mut sender).await;
    let dav_auth = issue_dav_credential(&mut sender, &session).await;

    let doc = Bytes::from("webdav-over-edge-h2|".repeat(4096));
    let put = session.request(b"PUT", "/dav/docs/edge.txt", doc.clone());
    assert!(put.headers().get(http::header::HOST).is_none());
    let (status, body) = send(&mut sender, put).await;
    assert_eq!(status, StatusCode::CREATED, "{body:?}");
    let (status, body) = send(
        &mut sender,
        session.request(b"GET", "/dav/docs/edge.txt", Bytes::new()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, doc);
    // Native DAV clients can use the newly issued credential at the SAME public origin.
    let mut native = public_request(b"GET", "/dav/docs/edge.txt", Bytes::new());
    native
        .headers_mut()
        .insert(http::header::AUTHORIZATION, dav_auth.parse().unwrap());
    let (status, body) = send(&mut sender, native).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, doc);
    // Advance the cluster epoch immediately before a sensitive DAV mutation.
    // Revoking this separate static key must not quarantine the session.
    assert_static_key_crud(&mut sender, &session).await;
    assert_proppatch_multistatus(&mut sender, &session).await;
    let mut propfind = session.request(b"PROPFIND", "/dav/docs/", Bytes::new());
    propfind
        .headers_mut()
        .insert("depth", http::HeaderValue::from_static("1"));
    let (status, body) = send(&mut sender, propfind).await;
    assert_eq!(status, StatusCode::MULTI_STATUS);
    assert!(String::from_utf8_lossy(&body).contains("edge.txt"));

    // Without the session cookie the same multiplexed hop fails closed with a challenge.
    let anon = Request::builder()
        .method(Method::from_bytes(b"PROPFIND").unwrap())
        .version(Version::HTTP_2)
        .uri(format!("http://{DAV_HOST}/dav/docs/"))
        .header("x-forwarded-proto", "https")
        .body(Full::new(Bytes::new()))
        .unwrap();
    assert_eq!(send(&mut sender, anon).await.0, StatusCode::UNAUTHORIZED);

    drop(sender);
    edge.stop().await;
    gw.shutdown().await?;
    id.shutdown().await?;
    agent.shutdown()?;
    Ok(())
}
