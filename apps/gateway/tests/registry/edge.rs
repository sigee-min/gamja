//! Live `gamja-edge` (`PeerRole::Edge`) -> `gw-registry` cluster HTTP/2 + mTLS hop: ECR SigV4
//! JSON 1.1 calls and OCI v2 blob/manifest push + pull multiplexed as concurrent streams on
//! one h2c client connection, sent with only `:authority` (no `Host` header).

use super::{HOST, Harness, Key, OCI_MANIFEST, REGION, TARGET, digest};
use auth::sigv4::{SigV4Credentials, sha256_hex, sign_v4};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::Bytes;
use contracts::headers::amz;
use gamja_edge::{config::UpstreamTarget, router::EdgeRole, test_support::EdgeUnderTest};
use http::{Method, Request, StatusCode, Version};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http2::SendRequest;
use model::Result;
use serde_json::{Value, json};

const STREAMS: usize = 8;

pub(super) fn ecr_request(key: &Key, op: &str, payload: &Value) -> Request<Full<Bytes>> {
    let body = serde_json::to_vec(payload).unwrap();
    let date = model::time::format_amz_date(model::time::now_secs());
    let hash = sha256_hex(&body);
    let target = format!("{TARGET}{op}");
    let signed = [
        ("content-type", "application/x-amz-json-1.1"),
        ("host", HOST),
        (amz::CONTENT_SHA256, hash.as_str()),
        (amz::DATE, date.as_str()),
        (amz::TARGET, target.as_str()),
    ];
    let creds = SigV4Credentials {
        access_key: &key.access,
        secret_key: &key.secret,
        region: REGION,
        service: "ecr",
    };
    let authorization = sign_v4(creds, "POST", "/", "", &signed, &date, &hash);
    let mut builder = Request::builder()
        .method(Method::POST)
        .version(Version::HTTP_2)
        .uri(format!("http://{HOST}/"))
        .header("x-forwarded-proto", "https")
        .header(http::header::AUTHORIZATION, authorization);
    for (k, v) in signed.into_iter().filter(|(k, _)| *k != "host") {
        builder = builder.header(k, v);
    }
    builder.body(Full::new(Bytes::from(body))).unwrap()
}

fn oci_request(
    method: Method,
    path: &str,
    basic: &str,
    body: Option<(&str, Bytes)>,
) -> Request<Full<Bytes>> {
    let builder = Request::builder()
        .method(method)
        .version(Version::HTTP_2)
        .uri(format!("http://{HOST}/v2{path}"))
        .header("x-forwarded-proto", "https")
        .header(http::header::AUTHORIZATION, basic);
    match body {
        Some((ct, bytes)) => builder
            .header(http::header::CONTENT_TYPE, ct)
            .body(Full::new(bytes))
            .unwrap(),
        None => builder.body(Full::new(Bytes::new())).unwrap(),
    }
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

async fn ecr(sender: &mut SendRequest<Full<Bytes>>, key: &Key, op: &str, payload: Value) -> Value {
    let (status, body) = send(sender, ecr_request(key, op, &payload)).await;
    assert_eq!(status, StatusCode::OK, "{op}: {body:?}");
    serde_json::from_slice(&body).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn edge_h2_multiplexes_oci_v2_push_pull_and_ecr_sigv4_streams() -> Result<()> {
    // The gateway trusts `X-Forwarded-*` only because the edge dials it as a verified
    // `PeerRole::Edge` mTLS peer (no proxy IP/CIDR trust); the client is the outer ingress.
    let h = Harness::start().await?;
    let key = h
        .key(
            "ecr-edge",
            json!([{"Effect": "Allow", "Action": "ecr:*", "Resource": "*"}]),
        )
        .await;
    let gw_addr = h.gw.registry_addr().to_string();
    let edge_slot = gateway_kit::http::test_support::peer_tls_slot(
        h._mtls.pki(),
        pki::PeerRole::Edge,
        "edge-1",
    );
    let edge = EdgeUnderTest::start(EdgeRole::Data, edge_slot, |up| {
        up.gw_registry = UpstreamTarget::new(gw_addr, "localhost");
    })
    .await;
    let mut sender = edge.h2c::<Full<Bytes>>().await;

    ecr(
        &mut sender,
        &key,
        "CreateRepository",
        json!({"repositoryName": "team/edge"}),
    )
    .await;
    let auth = ecr(&mut sender, &key, "GetAuthorizationToken", json!({})).await;
    let token = auth["authorizationData"][0]["authorizationToken"]
        .as_str()
        .unwrap();
    let basic = format!("Basic {token}");

    // Concurrent OCI layer push + pull streams interleaved with ECR JSON 1.1 streams.
    let mut tasks = tokio::task::JoinSet::new();
    for i in 0..STREAMS {
        let mut sender = sender.clone();
        let basic = basic.clone();
        let key = Key {
            access: key.access.clone(),
            secret: key.secret.clone(),
            session_token: None,
        };
        tasks.spawn(async move {
            let layer = Bytes::from(format!("edge-layer-{i:02}|").repeat(8192));
            let d = digest(&layer);
            let push = oci_request(
                Method::POST,
                &format!("/team/edge/blobs/uploads/?digest={d}"),
                &basic,
                Some(("application/octet-stream", layer.clone())),
            );
            assert_eq!(
                send(&mut sender, push).await.0,
                StatusCode::CREATED,
                "push {i}"
            );
            let repos = ecr(&mut sender, &key, "DescribeRepositories", json!({})).await;
            assert!(!repos["repositories"].as_array().unwrap().is_empty());
            let pull = oci_request(Method::GET, &format!("/team/edge/blobs/{d}"), &basic, None);
            let (status, body) = send(&mut sender, pull).await;
            assert_eq!(status, StatusCode::OK, "pull {i}");
            assert_eq!(body, layer, "layer {i}");
            (d, layer.len())
        });
    }
    let mut layers = Vec::new();
    while let Some(joined) = tasks.join_next().await {
        layers.push(joined.unwrap());
    }

    let config = Bytes::from_static(br#"{"architecture":"amd64","os":"linux"}"#);
    let config_digest = digest(&config);
    let push = oci_request(
        Method::POST,
        &format!("/team/edge/blobs/uploads/?digest={config_digest}"),
        &basic,
        Some(("application/octet-stream", config.clone())),
    );
    assert_eq!(send(&mut sender, push).await.0, StatusCode::CREATED);
    let manifest = Bytes::from(serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": OCI_MANIFEST,
        "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": config_digest, "size": config.len()},
        "layers": layers.iter().map(|(d, n)| json!({"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": d, "size": n})).collect::<Vec<_>>()
    }))
    .unwrap());
    let put = oci_request(
        Method::PUT,
        "/team/edge/manifests/v1",
        &basic,
        Some((OCI_MANIFEST, manifest.clone())),
    );
    assert_eq!(send(&mut sender, put).await.0, StatusCode::CREATED);
    let get = oci_request(Method::GET, "/team/edge/manifests/v1", &basic, None);
    assert_eq!(send(&mut sender, get).await, (StatusCode::OK, manifest));
    let images = ecr(
        &mut sender,
        &key,
        "ListImages",
        json!({"repositoryName": "team/edge"}),
    )
    .await;
    assert_eq!(images["imageIds"][0]["imageTag"], "v1");

    // A tampered login token is rejected upstream through the same multiplexed connection.
    let tampered = format!("Basic {}", STANDARD.encode("AWS:gecr1.AAAA.BBBB"));
    let denied = oci_request(Method::GET, "/team/edge/manifests/v1", &tampered, None);
    assert_eq!(send(&mut sender, denied).await.0, StatusCode::UNAUTHORIZED);

    drop(sender);
    edge.stop().await;
    h.gw.shutdown().await
}
