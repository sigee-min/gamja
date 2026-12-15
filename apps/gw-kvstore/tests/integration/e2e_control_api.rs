//! Cross-boundary E2E integration tests for `gamja-gw-kvstore` `:8088` HTTP/2 + mTLS control
//! plane (Gamja native `/v1/kvstore/clusters` JSON + AWS ElastiCache Query/JSON compatibility)
//! and `:6379` RESP2/RESP3 data plane with strict tenant isolation.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::common;

use auth::sigv4::{SIGV4_ALGORITHM, derive_signing_key};
use bytes::Bytes;
use common::{
    LiveKvStoreStack, PresignTokenParams, RespTestClient, create_oidc_role_in_ns,
    generate_kvstore_auth_token, mint_akia_key_in_ns,
};
use contracts::authz::Arn;
use hmac::{Hmac, KeyInit, Mac};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};
use kvstore::RespValue;
use model::time::{format_amz_date, now_secs};
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{net::SocketAddr, sync::Arc};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

type HmacSha256 = Hmac<Sha256>;

struct SigV4Creds<'a> {
    service: &'a str,
    ak: &'a str,
    sk: &'a str,
}

struct MtlsMaterial<'a> {
    ca_pem: &'a [u8],
    cert_pem: &'a [u8],
    key_pem: &'a [u8],
}

fn build_mtls_connector(
    ca_pem: &[u8],
    cert_pem: &[u8],
    key_pem: &[u8],
    alpn: &[&[u8]],
) -> TlsConnector {
    let mut roots = RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(ca_pem) {
        roots.add(c.unwrap()).unwrap();
    }
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
        .map(Result::unwrap)
        .collect();
    let key = PrivateKeyDer::from_pem_slice(key_pem).unwrap();
    let mut cfg = ClientConfig::builder_with_provider(pki::tls::ring_crypto_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(certs, key)
        .unwrap();
    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    TlsConnector::from(Arc::new(cfg))
}

fn sign_sigv4_headers(
    method: &str,
    path: &str,
    host: &str,
    body: &[u8],
    creds: &SigV4Creds<'_>,
    extra_headers: &[(&str, &str)],
) -> HeaderMap {
    let amz_date = format_amz_date(now_secs());
    let date_stamp = &amz_date[..8];
    let payload_hash = model::hex::encode(&Sha256::digest(body));

    let mut headers = HeaderMap::new();
    headers.insert(header::HOST, HeaderValue::from_str(host).unwrap());
    headers.insert(
        HeaderName::from_static("x-amz-date"),
        HeaderValue::from_str(&amz_date).unwrap(),
    );
    headers.insert(
        HeaderName::from_static("x-amz-content-sha256"),
        HeaderValue::from_str(&payload_hash).unwrap(),
    );
    for &(k, v) in extra_headers {
        headers.insert(
            HeaderName::from_bytes(k.as_bytes()).unwrap(),
            HeaderValue::from_str(v).unwrap(),
        );
    }

    let mut signed: Vec<(String, String)> = headers
        .iter()
        .map(|(k, v)| {
            (
                k.as_str().to_ascii_lowercase(),
                v.to_str().unwrap().trim().to_owned(),
            )
        })
        .collect();
    signed.sort_by(|a, b| a.0.cmp(&b.0));

    let canonical_headers: String = signed.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
    let signed_headers: String = signed
        .iter()
        .map(|(k, _)| k.as_str())
        .collect::<Vec<_>>()
        .join(";");
    let canonical_req =
        format!("{method}\n{path}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}");
    let req_hash = model::hex::encode(&Sha256::digest(canonical_req.as_bytes()));
    let scope = format!("{date_stamp}/us-east-1/{}/aws4_request", creds.service);
    let string_to_sign = format!("{SIGV4_ALGORITHM}\n{amz_date}\n{scope}\n{req_hash}");
    let key = derive_signing_key(creds.sk, date_stamp, "us-east-1", creds.service);
    let mut mac = HmacSha256::new_from_slice(key.as_slice()).unwrap();
    mac.update(string_to_sign.as_bytes());
    let sig = model::hex::encode(&mac.finalize().into_bytes());
    let auth_val = format!(
        "{SIGV4_ALGORITHM} Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={sig}",
        creds.ak
    );
    headers.insert(
        header::AUTHORIZATION,
        HeaderValue::from_str(&auth_val).unwrap(),
    );
    headers
}

async fn send_h2_mtls(
    addr: SocketAddr,
    tls_mat: &MtlsMaterial<'_>,
    method: Method,
    uri: &str,
    headers: HeaderMap,
    body: Vec<u8>,
) -> (StatusCode, Vec<u8>) {
    let connector =
        build_mtls_connector(tls_mat.ca_pem, tls_mat.cert_pem, tls_mat.key_pem, &[b"h2"]);
    let tcp = TcpStream::connect(addr).await.unwrap();
    let tls = connector
        .connect(ServerName::try_from("127.0.0.1").unwrap(), tcp)
        .await
        .unwrap();
    let (mut sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut req = Request::builder()
        .method(method)
        .uri(format!("https://{addr}{uri}"))
        .body(Full::new(Bytes::from(body)))
        .unwrap();
    for (k, v) in headers {
        if let Some(name) = k
            && name != header::HOST
        {
            req.headers_mut().insert(name, v);
        }
    }
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    (status, bytes)
}

#[tokio::test]
async fn cross_protocol_native_elasticache_resp_and_tenant_isolation() {
    let stack = LiveKvStoreStack::start().await;
    let api_addr = stack.pod_a.api_addr();
    let host = api_addr.to_string();
    let edge_tls = MtlsMaterial {
        ca_pem: &stack.ca_pem,
        cert_pem: &stack.edge_cert_pem,
        key_pem: &stack.edge_key_pem,
    };

    // Tenant A uses an AWS `elasticache:*` / `arn:aws:elasticache:...` policy.
    let acme_aws_policy = r#"{
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["elasticache:*"],
            "Resource": ["arn:aws:elasticache:us-east-1:*:cluster:*", "arn:aws:elasticache:us-east-1:*:user:*"]
        }]
    }"#;
    let (acme_ak, acme_sk) =
        mint_akia_key_in_ns(&stack.id_authority, "acme", "acme-kv", acme_aws_policy).await;

    // Tenant A OIDC role uses a Gamja native `kvstore:*` / `arn:gamja:kvstore:...` policy.
    let acme_native_policy = r#"{
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["kvstore:*"],
            "Resource": ["arn:gamja:kvstore:us-east-1:acme:cluster:*", "arn:gamja:kvstore:us-east-1:acme:user:*"]
        }]
    }"#;
    let acme_oidc_role = create_oidc_role_in_ns(
        &stack.id_authority,
        "acme",
        "acme-oidc",
        "alice@acme.test",
        acme_native_policy,
    );
    let acme_jwt = stack.oidc.sign_jwt("alice@acme.test", &acme_oidc_role);

    // Tenant B has full permissions inside `beta` only.
    let beta_policy = r#"{
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["kvstore:*"],
            "Resource": ["arn:gamja:kvstore:us-east-1:beta:cluster:*", "arn:gamja:kvstore:us-east-1:beta:user:*"]
        }]
    }"#;
    let (beta_ak, beta_sk) =
        mint_akia_key_in_ns(&stack.id_authority, "beta", "beta-kv", beta_policy).await;
    let denied_policy = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"kvstore:DescribeClusters","Resource":"*"}]}"#;
    let (denied_ak, denied_sk) = mint_akia_key_in_ns(
        &stack.id_authority,
        "beta",
        "request-id-denied",
        denied_policy,
    )
    .await;
    let denied_oidc_role = create_oidc_role_in_ns(
        &stack.id_authority,
        "beta",
        "request-id-oidc-denied",
        "request-id@beta.test",
        denied_policy,
    );
    let denied_jwt = stack
        .oidc
        .sign_jwt("request-id@beta.test", &denied_oidc_role);
    stack.sync_all_pods_authz();

    // A valid signed but IAM-denied operation must echo the same ID through all control wire
    // formats, with the structured request ID and thread-local log span present at evaluation.
    {
        use gateway_kit::http::{
            ClusterTlsReloader,
            test_support::{
                SignedCall, assert_authorizer_request_id, attach_edge_request_id, h2_send,
                signed_h2_request,
            },
        };
        let edge = ClusterTlsReloader::new()
            .install_material(&stack.edge_cert_pem, &stack.edge_key_pem, &stack.ca_pem)
            .unwrap();
        for (method, path, service, headers, body, xml) in [
            (
                Method::GET,
                "/v1/kvstore/clusters/protected",
                "kvstore",
                &[][..],
                b"".as_slice(),
                false,
            ),
            (
                Method::POST,
                "/",
                "elasticache",
                &[
                    ("x-amz-target", "AmazonElastiCache.DescribeCacheClusters"),
                    ("content-type", "application/x-amz-json-1.1"),
                ][..],
                b"{}",
                false,
            ),
            (
                Method::POST,
                "/",
                "elasticache",
                &[("content-type", "application/x-www-form-urlencoded")][..],
                b"Action=DescribeCacheClusters&Version=2015-02-02",
                true,
            ),
        ] {
            let call = SignedCall {
                method,
                path,
                service,
                region: "us-east-1",
                headers,
                body,
            };
            let mut request = signed_h2_request(api_addr.port(), &denied_ak, &denied_sk, &call);
            let id = attach_edge_request_id(&mut request);
            let capture = model::log::LogCapture::new(model::log::LogLevel::Debug);
            let response = h2_send(&edge, api_addr, request).await;
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "{response:?}");
            assert_eq!(response.headers()["x-amzn-requestid"], id.as_str());
            if xml {
                let body = std::str::from_utf8(response.body()).unwrap();
                assert!(body.contains(&format!("<RequestId>{id}</RequestId>")));
                assert!(body.contains("<Code>AccessDeniedException</Code>"));
            } else {
                let body: Value = serde_json::from_slice(response.body()).unwrap();
                assert_eq!(body["RequestId"], id);
                if service == "kvstore" {
                    assert_eq!(body["error"]["code"], "AccessDenied");
                } else {
                    assert_eq!(body["__type"], "AccessDeniedException");
                }
            }
            assert_authorizer_request_id(&capture, &id, "kvstore:DescribeClusters", None);
        }

        // The native bearer path has its own blocking authorization boundary.
        let mut request = Request::builder()
            .method(Method::GET)
            .version(http::Version::HTTP_2)
            .uri(format!(
                "https://localhost:{}/v1/kvstore/clusters/protected",
                api_addr.port()
            ))
            .header(header::AUTHORIZATION, format!("Bearer {denied_jwt}"))
            .body(Full::new(Bytes::new()))
            .unwrap();
        let id = attach_edge_request_id(&mut request);
        let capture = model::log::LogCapture::new(model::log::LogLevel::Debug);
        let response = h2_send(&edge, api_addr, request).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{response:?}");
        assert_eq!(response.headers()["x-amzn-requestid"], id.as_str());
        let body: Value = serde_json::from_slice(response.body()).unwrap();
        assert_eq!(body["RequestId"], id);
        assert_eq!(body["error"]["code"], "AccessDenied");
        assert_authorizer_request_id(&capture, &id, "kvstore:DescribeClusters", None);
    }

    let acme_ec = SigV4Creds {
        service: "elasticache",
        ak: &acme_ak,
        sk: &acme_sk,
    };
    let acme_kv = SigV4Creds {
        service: "kvstore",
        ak: &acme_ak,
        sk: &acme_sk,
    };
    let beta_ec = SigV4Creds {
        service: "elasticache",
        ak: &beta_ak,
        sk: &beta_sk,
    };

    // 1. mTLS PeerRole::Edge allowlist: wrong role (GatewayS3) is rejected fail-closed with 403.
    {
        let wrong_tls = MtlsMaterial {
            ca_pem: &stack.ca_pem,
            cert_pem: &stack.wrong_role_cert_pem,
            key_pem: &stack.wrong_role_key_pem,
        };
        let (st, _) = send_h2_mtls(
            api_addr,
            &wrong_tls,
            Method::GET,
            "/v1/kvstore/clusters",
            HeaderMap::new(),
            Vec::new(),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::FORBIDDEN,
            "wrong PeerRole must be rejected with 403 by mTLS allowlist"
        );
    }

    // 2. Create cluster via Gamja native POST /v1/kvstore/clusters using Bearer OIDC JWT over H2+mTLS.
    let create_body = serde_json::to_vec(&json!({
        "cluster_id": "native-c1",
        "tags": { "env": "prod" }
    }))
    .unwrap();
    let mut bearer_hdrs = HeaderMap::new();
    bearer_hdrs.insert(
        header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {acme_jwt}")).unwrap(),
    );
    bearer_hdrs.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    let (st, raw) = send_h2_mtls(
        api_addr,
        &edge_tls,
        Method::POST,
        "/v1/kvstore/clusters",
        bearer_hdrs.clone(),
        create_body,
    )
    .await;
    assert_eq!(
        st,
        StatusCode::CREATED,
        "body={}",
        String::from_utf8_lossy(&raw)
    );
    let created: Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(
        created["arn"],
        "arn:gamja:kvstore:us-east-1:acme:cluster:native-c1"
    );
    assert_eq!(created["engine"], "kvstore");
    let advertised = SocketAddr::new(
        created["endpoint_host"].as_str().unwrap().parse().unwrap(),
        created["endpoint_port"]
            .as_u64()
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_eq!(advertised, stack.public_resp_addr());
    assert_ne!(advertised, stack.pod_a.resp_addr());
    assert_ne!(advertised, stack.pod_b.resp_addr());

    // 3. Immediately visible via AWS ElastiCache Query XML DescribeCacheClusters (SigV4 "elasticache").
    let query_body = b"Action=DescribeCacheClusters&CacheClusterId=native-c1".to_vec();
    let hdrs = sign_sigv4_headers(
        "POST",
        "/",
        &host,
        &query_body,
        &acme_ec,
        &[("content-type", "application/x-www-form-urlencoded")],
    );
    let (st, xml_bytes) =
        send_h2_mtls(api_addr, &edge_tls, Method::POST, "/", hdrs, query_body).await;
    assert_eq!(
        st,
        StatusCode::OK,
        "xml={}",
        String::from_utf8_lossy(&xml_bytes)
    );
    let xml = String::from_utf8(xml_bytes).unwrap();
    let expected_aws_arn = Arn::kvstore_cluster("us-east-1", "acme", "native-c1").to_aws_arn();
    assert!(
        xml.contains(&format!("<ARN>{expected_aws_arn}</ARN>")),
        "xml={xml}"
    );
    assert!(xml.contains("<Engine>valkey</Engine>"), "xml={xml}");

    // 4. Create cluster via AWS ElastiCache X-Amz-Target JSON (SigV4 "kvstore" against AWS policy).
    let ec_create = serde_json::to_vec(&json!({
        "CacheClusterId": "ec-c2",
        "Engine": "valkey",
        "TransitEncryptionEnabled": true,
        "Tags": [{ "Key": "tier", "Value": "gold" }]
    }))
    .unwrap();
    let hdrs = sign_sigv4_headers(
        "POST",
        "/",
        &host,
        &ec_create,
        &acme_kv,
        &[
            ("content-type", "application/x-amz-json-1.1"),
            ("x-amz-target", "AmazonElastiCache.CreateCacheCluster"),
        ],
    );
    let (st, ec_raw) = send_h2_mtls(api_addr, &edge_tls, Method::POST, "/", hdrs, ec_create).await;
    assert_eq!(
        st,
        StatusCode::OK,
        "body={}",
        String::from_utf8_lossy(&ec_raw)
    );
    let ec_json: Value = serde_json::from_slice(&ec_raw).unwrap();
    let ec_c2_aws_arn = ec_json["CacheCluster"]["ARN"].as_str().unwrap().to_owned();
    assert_eq!(
        ec_c2_aws_arn,
        Arn::kvstore_cluster("us-east-1", "acme", "ec-c2").to_aws_arn()
    );

    // 5. Immediately visible via Gamja native GET /v1/kvstore/clusters/ec-c2 with canonical ARN.
    let (st, get_raw) = send_h2_mtls(
        api_addr,
        &edge_tls,
        Method::GET,
        "/v1/kvstore/clusters/ec-c2",
        bearer_hdrs.clone(),
        Vec::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let get_json: Value = serde_json::from_slice(&get_raw).unwrap();
    assert_eq!(
        get_json["arn"],
        "arn:gamja:kvstore:us-east-1:acme:cluster:ec-c2"
    );
    assert_eq!(get_json["tags"]["tier"], "gold");
    assert_eq!(get_json["endpoint_host"], created["endpoint_host"]);
    assert_eq!(get_json["endpoint_port"], created["endpoint_port"]);
    assert_eq!(
        ec_json["CacheCluster"]["ConfigurationEndpoint"]["Address"],
        created["endpoint_host"]
    );
    assert_eq!(
        ec_json["CacheCluster"]["ConfigurationEndpoint"]["Port"],
        created["endpoint_port"]
    );

    // Bounded continuations work across pods and all three wire formats.
    let (st, page) = send_h2_mtls(
        api_addr,
        &edge_tls,
        Method::GET,
        "/v1/kvstore/clusters?limit=1",
        bearer_hdrs.clone(),
        Vec::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let page: Value = serde_json::from_slice(&page).unwrap();
    let next = page["next_token"].as_str().unwrap();
    assert!(!next.is_empty());
    assert_eq!(page, json!({"clusters":[get_json],"next_token":next}));
    let (st, page) = send_h2_mtls(
        stack.pod_b.api_addr(),
        &edge_tls,
        Method::GET,
        &format!("/v1/kvstore/clusters?limit=1&next_token={next}"),
        bearer_hdrs.clone(),
        Vec::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let page: Value = serde_json::from_slice(&page).unwrap();
    assert_eq!(page, json!({"clusters":[created],"next_token":null}));

    let mut marker = None;
    for expected in ["ec-c2", "native-c1"] {
        let mut payload = json!({"MaxRecords":1});
        if let Some(marker) = marker.as_ref() {
            payload["Marker"] = json!(marker);
        }
        let body = serde_json::to_vec(&payload).unwrap();
        let headers = sign_sigv4_headers(
            "POST",
            "/",
            &host,
            &body,
            &acme_ec,
            &[
                ("content-type", "application/x-amz-json-1.1"),
                ("x-amz-target", "AmazonElastiCache.DescribeCacheClusters"),
            ],
        );
        let (st, raw) = send_h2_mtls(api_addr, &edge_tls, Method::POST, "/", headers, body).await;
        assert_eq!(st, StatusCode::OK);
        let page: Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(page["CacheClusters"].as_array().unwrap().len(), 1);
        assert_eq!(page["CacheClusters"][0]["CacheClusterId"], expected);
        marker = page["Marker"].as_str().map(str::to_owned);
        if expected == "ec-c2" {
            assert_eq!(marker.as_deref(), Some("ec-c2"));
        }
    }
    assert!(marker.is_none());

    let mut marker = String::new();
    for expected in ["ec-c2", "native-c1"] {
        let body = format!("Action=DescribeCacheClusters&MaxRecords=1{marker}").into_bytes();
        let headers = sign_sigv4_headers(
            "POST",
            "/",
            &host,
            &body,
            &acme_ec,
            &[("content-type", "application/x-www-form-urlencoded")],
        );
        let (st, raw) = send_h2_mtls(api_addr, &edge_tls, Method::POST, "/", headers, body).await;
        assert_eq!(st, StatusCode::OK);
        let xml = String::from_utf8(raw).unwrap();
        assert_eq!(xml.matches("<CacheClusterId>").count(), 1);
        assert!(xml.contains(&format!("<CacheClusterId>{expected}</CacheClusterId>")));
        if expected == "ec-c2" {
            let next = xml
                .split_once("<Marker>")
                .unwrap()
                .1
                .split_once("</Marker>")
                .unwrap()
                .0;
            marker = format!("&Marker={next}");
        } else {
            assert!(!xml.contains("<Marker>"));
        }
    }

    // Per-request endpoint overrides cannot replace the configured Edge address.
    let invalid =
        serde_json::to_vec(&json!({"cluster_id":"bad-endpoint", "endpoint_host":"pod.local"}))
            .unwrap();
    let (st, _) = send_h2_mtls(
        api_addr,
        &edge_tls,
        Method::POST,
        "/v1/kvstore/clusters",
        bearer_hdrs.clone(),
        invalid,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let invalid_port = if advertised.port() == 6379 {
        6380
    } else {
        6379
    };
    let body = format!("Action=CreateCacheCluster&CacheClusterId=bad-port&Port={invalid_port}")
        .into_bytes();
    let headers = sign_sigv4_headers(
        "POST",
        "/",
        &host,
        &body,
        &acme_ec,
        &[("content-type", "application/x-www-form-urlencoded")],
    );
    let (st, raw) = send_h2_mtls(api_addr, &edge_tls, Method::POST, "/", headers, body).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(String::from_utf8_lossy(&raw).contains("InvalidParameterValueException"));

    // 6. Modify via PATCH /v1/kvstore/clusters/native-c1 and ElastiCache ModifyCacheCluster.
    let patch_body = serde_json::to_vec(&json!({ "tls_enabled": false })).unwrap();
    let (st, patch_raw) = send_h2_mtls(
        api_addr,
        &edge_tls,
        Method::PATCH,
        "/v1/kvstore/clusters/native-c1",
        bearer_hdrs.clone(),
        patch_body,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let patch_json: Value = serde_json::from_slice(&patch_raw).unwrap();
    assert_eq!(patch_json["tls_enabled"], false);

    let mod_ec =
        b"Action=ModifyCacheCluster&CacheClusterId=native-c1&TransitEncryptionEnabled=true"
            .to_vec();
    let hdrs = sign_sigv4_headers(
        "POST",
        "/",
        &host,
        &mod_ec,
        &acme_ec,
        &[("content-type", "application/x-www-form-urlencoded")],
    );
    let (st, mod_raw) = send_h2_mtls(api_addr, &edge_tls, Method::POST, "/", hdrs, mod_ec).await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        String::from_utf8_lossy(&mod_raw)
            .contains("<TransitEncryptionEnabled>true</TransitEncryptionEnabled>")
    );

    // 7. ElastiCache Tag lifecycle: AddTagsToResource, ListTagsForResource, RemoveTagsFromResource.
    let add_tags = serde_json::to_vec(&json!({
        "ResourceName": ec_c2_aws_arn,
        "Tags": [{ "Key": "owner", "Value": "platform" }]
    }))
    .unwrap();
    let hdrs = sign_sigv4_headers(
        "POST",
        "/",
        &host,
        &add_tags,
        &acme_ec,
        &[
            ("content-type", "application/x-amz-json-1.1"),
            ("x-amz-target", "AmazonElastiCache.AddTagsToResource"),
        ],
    );
    let (st, tag_raw) = send_h2_mtls(api_addr, &edge_tls, Method::POST, "/", hdrs, add_tags).await;
    assert_eq!(st, StatusCode::OK);
    let tag_val: Value = serde_json::from_slice(&tag_raw).unwrap();
    assert_eq!(tag_val["TagList"].as_array().unwrap().len(), 2);

    let list_tags = serde_json::to_vec(&json!({ "ResourceName": ec_c2_aws_arn })).unwrap();
    let hdrs = sign_sigv4_headers(
        "POST",
        "/",
        &host,
        &list_tags,
        &acme_ec,
        &[
            ("content-type", "application/x-amz-json-1.1"),
            ("x-amz-target", "AmazonElastiCache.ListTagsForResource"),
        ],
    );
    let (st, lt_raw) = send_h2_mtls(api_addr, &edge_tls, Method::POST, "/", hdrs, list_tags).await;
    assert_eq!(st, StatusCode::OK);
    let lt_val: Value = serde_json::from_slice(&lt_raw).unwrap();
    assert_eq!(lt_val["TagList"].as_array().unwrap().len(), 2);

    let rm_tags = serde_json::to_vec(&json!({
        "ResourceName": ec_c2_aws_arn,
        "TagKeys": ["tier"]
    }))
    .unwrap();
    let hdrs = sign_sigv4_headers(
        "POST",
        "/",
        &host,
        &rm_tags,
        &acme_ec,
        &[
            ("content-type", "application/x-amz-json-1.1"),
            ("x-amz-target", "AmazonElastiCache.RemoveTagsFromResource"),
        ],
    );
    let (st, rm_raw) = send_h2_mtls(api_addr, &edge_tls, Method::POST, "/", hdrs, rm_tags).await;
    assert_eq!(st, StatusCode::OK);
    let rm_val: Value = serde_json::from_slice(&rm_raw).unwrap();
    assert_eq!(rm_val["TagList"].as_array().unwrap().len(), 1);
    assert_eq!(rm_val["TagList"][0]["Key"], "owner");

    // 8. Unsupported ElastiCache action fails closed with UnsupportedOperation.
    let unsup = b"Action=CreateSnapshot&CacheClusterId=ec-c2".to_vec();
    let hdrs = sign_sigv4_headers(
        "POST",
        "/",
        &host,
        &unsup,
        &acme_ec,
        &[("content-type", "application/x-www-form-urlencoded")],
    );
    let (st, unsup_raw) = send_h2_mtls(api_addr, &edge_tls, Method::POST, "/", hdrs, unsup).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(String::from_utf8_lossy(&unsup_raw).contains("<Code>UnsupportedOperation</Code>"));

    // 9. Cross-tenant isolation: Tenant B cannot see or tag Tenant A's clusters.
    let beta_desc = b"Action=DescribeCacheClusters&CacheClusterId=ec-c2".to_vec();
    let hdrs = sign_sigv4_headers(
        "POST",
        "/",
        &host,
        &beta_desc,
        &beta_ec,
        &[("content-type", "application/x-www-form-urlencoded")],
    );
    let (st, beta_raw) =
        send_h2_mtls(api_addr, &edge_tls, Method::POST, "/", hdrs, beta_desc).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    assert!(String::from_utf8_lossy(&beta_raw).contains("CacheClusterNotFoundFault"));

    let beta_tags = serde_json::to_vec(&json!({ "ResourceName": ec_c2_aws_arn })).unwrap();
    let hdrs = sign_sigv4_headers(
        "POST",
        "/",
        &host,
        &beta_tags,
        &beta_ec,
        &[
            ("content-type", "application/x-amz-json-1.1"),
            ("x-amz-target", "AmazonElastiCache.ListTagsForResource"),
        ],
    );
    let (st, _) = send_h2_mtls(api_addr, &edge_tls, Method::POST, "/", hdrs, beta_tags).await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 10. Connect through the endpoint returned by CreateCluster in RESP2 and
    // RESP3. The signed host selects a catalog entry independently of the socket.
    stack.create_cluster("beta", "native-c1");
    let token = |cluster: &str, user: &str, ak: &str, sk: &str| {
        generate_kvstore_auth_token(&PresignTokenParams {
            host_port: cluster,
            region: "us-east-1",
            service: "elasticache",
            user,
            access_key: ak,
            secret_key: sk,
            session_token: None,
            epoch_secs: now_secs(),
            expires_secs: 300,
        })
    };
    let acme = |id: &str| token(id, "app-a", &acme_ak, &acme_sk);
    let acme_tok = acme("native-c1");
    let beta_tok = generate_kvstore_auth_token(&PresignTokenParams {
        host_port: "native-c1",
        region: "us-east-1",
        service: "kvstore",
        user: "app-b",
        access_key: &beta_ak,
        secret_key: &beta_sk,
        session_token: None,
        epoch_secs: now_secs(),
        expires_secs: 300,
    });
    let mut cli_a = RespTestClient::connect_server_tls(advertised, &stack.ca_pem).await;
    assert_eq!(
        cli_a.cmd(&["AUTH", "app-a", &acme_tok]).await,
        RespValue::SimpleString(Bytes::from_static(b"OK"))
    );
    assert_eq!(
        cli_a.cmd(&["SET", "shared-key", "acme-secret"]).await,
        RespValue::SimpleString(Bytes::from_static(b"OK"))
    );
    let mut cli_a3 = RespTestClient::connect_server_tls(advertised, &stack.ca_pem).await;
    assert!(matches!(
        cli_a3
            .cmd(&["HELLO", "3", "AUTH", "app-a", &acme_tok])
            .await,
        RespValue::Map(_)
    ));
    assert_eq!(
        cli_a3.cmd(&["GET", "shared-key"]).await,
        RespValue::bulk("acme-secret")
    );
    let mut cli_b = RespTestClient::connect_server_tls(advertised, &stack.ca_pem).await;
    assert_eq!(
        cli_b.cmd(&["AUTH", "app-b", &beta_tok]).await,
        RespValue::SimpleString(Bytes::from_static(b"OK"))
    );
    assert_eq!(cli_b.cmd(&["GET", "shared-key"]).await, RespValue::Null);
    assert!(matches!(
        cli_b.cmd(&["HELLO", "3"]).await,
        RespValue::Map(_)
    ));
    assert_eq!(cli_b.cmd(&["GET", "shared-key"]).await, RespValue::Null);
    assert_eq!(
        cli_b.cmd(&["SET", "shared-key", "beta-only"]).await,
        RespValue::SimpleString(Bytes::from_static(b"OK"))
    );
    assert_eq!(
        cli_a.cmd(&["GET", "shared-key"]).await,
        RespValue::bulk("acme-secret")
    );
    assert_eq!(
        cli_a3.cmd(&["GET", "shared-key"]).await,
        RespValue::bulk("acme-secret")
    );
    assert_eq!(
        cli_b.cmd(&["GET", "shared-key"]).await,
        RespValue::bulk("beta-only")
    );
    let ec = acme("ec-c2");
    let mut ec2 = RespTestClient::connect_server_tls(advertised, &stack.ca_pem).await;
    assert_eq!(ec2.cmd(&["AUTH", "app-a", &ec]).await, RespValue::ok());
    assert_eq!(ec2.cmd(&["GET", "shared-key"]).await, RespValue::Null);
    assert_eq!(ec2.cmd(&["SET", "shared-key", "ec"]).await, RespValue::ok());
    let mut ec3 = RespTestClient::connect_server_tls(advertised, &stack.ca_pem).await;
    assert!(matches!(
        ec3.cmd(&["HELLO", "3", "AUTH", "app-a", &ec]).await,
        RespValue::Map(_)
    ));
    assert_eq!(ec3.cmd(&["GET", "shared-key"]).await, RespValue::bulk("ec"));
    assert!(matches!(
        cli_a.cmd(&["AUTH", "app-a", &ec]).await,
        RespValue::SimpleError(_)
    ));
    assert_eq!(
        cli_a.cmd(&["GET", "shared-key"]).await,
        RespValue::bulk("acme-secret")
    );

    Box::pin(check_cluster_binding(
        &stack,
        acme,
        &acme_tok,
        &ec,
        &acme_jwt,
        token("native-c1", "app-a", &denied_ak, &denied_sk),
    ))
    .await;
    drop((cli_a, cli_a3, cli_b));
    // 11. Delete clusters via DeleteCacheCluster and native DELETE /v1/kvstore/clusters/{id}.
    let del_ec = b"Action=DeleteCacheCluster&CacheClusterId=ec-c2".to_vec();
    let hdrs = sign_sigv4_headers(
        "POST",
        "/",
        &host,
        &del_ec,
        &acme_ec,
        &[("content-type", "application/x-www-form-urlencoded")],
    );
    let (st, _) = send_h2_mtls(api_addr, &edge_tls, Method::POST, "/", hdrs, del_ec).await;
    assert_eq!(st, StatusCode::OK);

    let (st, _) = send_h2_mtls(
        api_addr,
        &edge_tls,
        Method::DELETE,
        "/v1/kvstore/clusters/native-c1",
        bearer_hdrs.clone(),
        Vec::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    assert_eq!(ec2.cmd(&["GET", "shared-key"]).await, RespValue::bulk("ec"));
    let mut fresh = stack.connect_pod_a_tls().await;
    assert!(matches!(
        fresh.cmd(&["AUTH", "app-a", &ec]).await,
        RespValue::SimpleError(_)
    ));
    drop((fresh, ec2, ec3));
    let (st, list_raw) = send_h2_mtls(
        api_addr,
        &edge_tls,
        Method::GET,
        "/v1/kvstore/clusters",
        bearer_hdrs,
        Vec::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let list_json: Value = serde_json::from_slice(&list_raw).unwrap();
    assert_eq!(list_json["clusters"].as_array().unwrap().len(), 0);

    stack.shutdown().await;
}

async fn check_cluster_binding(
    stack: &LiveKvStoreStack,
    acme: impl Fn(&str) -> String,
    acme_tok: &str,
    ec: &str,
    acme_jwt: &str,
    denied: String,
) {
    for id in ["Native-c1", "01", "1"] {
        stack.create_cluster("acme", id);
    }
    for invalid in [
        acme("absent"),
        acme("bad:id"),
        acme("native-c1:443"),
        acme("u@native-c1"),
        acme("%6eative-c1"),
        acme_tok.replacen("native-c1", "Native-c1", 1),
        denied,
    ] {
        let mut bad = stack.connect_pod_a_tls().await;
        assert!(matches!(
            bad.cmd(&["AUTH", "app-a", &invalid]).await,
            RespValue::SimpleError(_)
        ));
        assert!(
            matches!(bad.cmd(&["GET","shared-key"]).await,RespValue::SimpleError(e) if e.starts_with(b"NOAUTH"))
        );
    }
    for id in ["Native-c1", "01", "1"] {
        let mut c = stack.connect_pod_a_tls().await;
        assert_eq!(c.cmd(&["AUTH", "app-a", &acme(id)]).await, RespValue::ok());
        assert_eq!(c.cmd(&["GET", "shared-key"]).await, RespValue::Null);
        assert_eq!(c.cmd(&["SET", "shared-key", id]).await, RespValue::ok());
        stack.catalog().delete_cluster("acme", id).unwrap();
    }
    let mut sub = stack.connect_pod_b_edge_mtls().await;
    assert!(matches!(
        sub.cmd(&["HELLO", "3", "AUTH", "native-c1", acme_jwt])
            .await,
        RespValue::Map(_)
    ));
    for cmd in ["SUBSCRIBE", "PSUBSCRIBE"] {
        assert!(matches!(sub.cmd(&[cmd, "scope"]).await, RespValue::Push(_)));
    }
    assert_eq!(sub.cmd(&["SELECT", "0"]).await, RespValue::ok());
    assert!(matches!(
        sub.cmd(&["SELECT", "1"]).await,
        RespValue::SimpleError(_)
    ));
    assert!(matches!(
        sub.cmd(&["UNSUBSCRIBE", "scope"]).await,
        RespValue::Push(_)
    ));
    assert!(matches!(
        sub.cmd(&["SELECT", "1"]).await,
        RespValue::SimpleError(_)
    ));
    let mut publisher = stack.connect_pod_a_tls().await;
    assert_eq!(publisher.cmd(&["AUTH", "app-a", ec]).await, RespValue::ok());
    assert_eq!(
        publisher.cmd(&["PUBLISH", "scope", "other-cluster"]).await,
        RespValue::integer(0)
    );
    let mut same = stack.connect_pod_a_tls().await;
    assert_eq!(
        same.cmd(&["AUTH", "app-a", acme_tok]).await,
        RespValue::ok()
    );
    assert_eq!(same.cmd(&["SELECT", "1"]).await, RespValue::ok());
    assert_eq!(
        same.cmd(&["PUBLISH", "scope", "other-db"]).await,
        RespValue::integer(0)
    );
    assert_eq!(same.cmd(&["SELECT", "0"]).await, RespValue::ok());
    assert_eq!(
        same.cmd(&["PUBLISH", "scope", "correct"]).await,
        RespValue::integer(0)
    );
    assert_eq!(
        sub.read_frame_timeout(std::time::Duration::from_secs(2))
            .await,
        Some(RespValue::Push(vec![
            RespValue::bulk("pmessage"),
            RespValue::bulk("scope"),
            RespValue::bulk("scope"),
            RespValue::bulk("correct")
        ]))
    );
    assert!(matches!(
        sub.cmd(&["PUNSUBSCRIBE", "scope"]).await,
        RespValue::Push(_)
    ));
    assert_eq!(sub.cmd(&["SELECT", "1"]).await, RespValue::ok());

    assert!(matches!(
        sub.cmd(&["SUBSCRIBE", "scope"]).await,
        RespValue::Push(_)
    ));
    assert_eq!(
        same.cmd(&["PUBLISH", "scope", "old-db"]).await,
        RespValue::integer(0)
    );
    assert_eq!(same.cmd(&["SELECT", "1"]).await, RespValue::ok());
    assert_eq!(
        same.cmd(&["PUBLISH", "scope", "new-db"]).await,
        RespValue::integer(0)
    );
    assert_eq!(
        sub.read_frame_timeout(std::time::Duration::from_secs(2))
            .await,
        Some(RespValue::Push(vec![
            RespValue::bulk("message"),
            RespValue::bulk("scope"),
            RespValue::bulk("new-db")
        ]))
    );
}

#[tokio::test]
async fn native_page_allocations_do_not_scale_with_tag_count() {
    use gamja_gw_kvstore::control_api::native::list_response;
    use kvstore::{ClusterPage, KvstoreClusterRecord};

    for token in [None, Some("next")] {
        let mut counts = Vec::new();
        for tags in [0, 50] {
            let page = ClusterPage {
                records: (0..100)
                    .map(|i| KvstoreClusterRecord {
                        namespace: "acme".into(),
                        cluster_id: format!("cluster-{i}"),
                        status: "available".into(),
                        engine: "gamja".into(),
                        endpoint_host: "cache.example".into(),
                        endpoint_port: 6379,
                        tls_enabled: true,
                        created_at_secs: 42,
                        tags: (0..tags)
                            .map(|j| (format!("k{j}"), format!("v{j}")))
                            .collect(),
                    })
                    .collect(),
                next_token: token.map(str::to_owned),
            };
            let mut response = None;
            let stats = allocation_counter::measure(|| {
                response = Some(list_response("us-east-1", page, "request"));
            });
            counts.push(stats.count_total);
            let body = response
                .unwrap()
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes();
            let wire: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(wire.as_object().unwrap().len(), 2);
            assert_eq!(wire.get("next_token"), Some(&json!(token)));
            assert_eq!(wire["clusters"].as_array().unwrap().len(), 100);
            assert_eq!(
                wire["clusters"][99],
                json!({
                "arn":"arn:gamja:kvstore:us-east-1:acme:cluster:cluster-99",
                "namespace":"acme","cluster_id":"cluster-99","status":"available","engine":"gamja",
                "endpoint_host":"cache.example","endpoint_port":6379,"tls_enabled":true,"created_at_secs":42,
                "tags":(0..tags).map(|j|(format!("k{j}"),format!("v{j}"))).collect::<std::collections::BTreeMap<_,_>>()
                })
            );
        }
        // Only the output buffer needs additional geometric growth for 5,000 tags.
        eprintln!("token={token:?}, allocations for 0 and 50 tags per record: {counts:?}");
        assert!(counts[1] <= counts[0] + 4, "{counts:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signed_cluster_publication_requires_exact_target_and_live_lease() {
    use contracts::stack_rpc::{
        self, Operation, Request, Response, StackTarget,
        mutation::{Action, Kind, MutationContext, ServiceReply},
    };
    let stack = LiveKvStoreStack::start().await;
    let (ak,sk)=mint_akia_key_in_ns(&stack.id_authority,"acme","writer",r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"kvstore:*","Resource":"arn:gamja:kvstore:us-east-1:acme:cluster:orders"}]}"#).await;
    stack.sync_all_pods_authz();
    use contracts::table::platform_specs::*;
    contracts::table::PlatformTableClient::from_unified(stack.agent.table_router().unwrap())
        .ensure_tables(&[
            auth_policies_spec(),
            auth_resource_policies_spec(),
            auth_sessions_spec(),
            shield_quarantine_spec(),
        ])
        .unwrap();
    let target = StackTarget::new("acme", "shop", "main");
    let Response::Lease(lease) =
        transport::ext_rpc::stack::delegated_call::<stack::registry::Registry>(
            &stack.id_pool,
            &Request {
                target: target.clone(),
                op: Operation::AcquireLease {
                    holder: "writer".into(),
                    manager: "cli".into(),
                    takeover: true,
                    ttl_ms: 60000,
                    destroy: false,
                },
            },
        )
        .unwrap()
        .unwrap()
    else {
        panic!("missing lease")
    };
    let api = stack.pod_a.api_addr();
    let edge = MtlsMaterial {
        ca_pem: &stack.ca_pem,
        cert_pem: &stack.edge_cert_pem,
        key_pem: &stack.edge_key_pem,
    };
    let creds = SigV4Creds {
        service: "kvstore",
        ak: &ak,
        sk: &sk,
    };
    let create = br#"{"cluster_id":"orders","tls_enabled":true}"#;
    let mut c = MutationContext {
        target,
        lease,
        kind: Kind::KvCluster,
        logical: "orders".into(),
        name: "orders".into(),
        action: Action::Create,
        expected_revision: None,
        operation_id: "ab".repeat(32),
        dependencies: Default::default(),
        payload: model::ChunkId::from_bytes(create).0,
    };
    let send = async |c: &MutationContext, method: Method, path: &str, body: &[u8]| {
        let header = c.encode(body).unwrap();
        let headers = sign_sigv4_headers(
            method.as_str(),
            path,
            &api.to_string(),
            body,
            &creds,
            &[(contracts::headers::STACK_MUTATION, &header)],
        );
        send_h2_mtls(api, &edge, method, path, headers, body.to_vec()).await
    };
    let collection = "/v1/kvstore/clusters";
    let item = "/v1/kvstore/clusters/orders";
    let mut wrong = c.clone();
    wrong.name = "denied".into();
    assert_eq!(
        send(&wrong, Method::POST, collection, create).await.0,
        StatusCode::FORBIDDEN
    );
    let (status, bytes) = send(&c, Method::POST, collection, create).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&bytes)
    );
    let ServiceReply::Published(id) = stack_rpc::decode(&bytes).unwrap() else {
        panic!("missing receipt")
    };
    assert_eq!(send(&c, Method::POST, collection, create).await.1, bytes);
    c.action = Action::Recover;
    assert_eq!(
        send(&c, Method::GET, "/v1/kvstore/clusters/other", b"")
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    let (status, bytes) = send(&c, Method::GET, item, b"").await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        matches!(stack_rpc::decode(&bytes).unwrap(),ServiceReply::Recovered{incarnation,revision:1,..} if incarnation==id)
    );
    let patch = br#"{"tags":{"env":"test"}}"#;
    c.action = Action::Update(id.clone());
    c.operation_id = "cd".repeat(32);
    c.expected_revision = Some(1);
    c.payload = model::ChunkId::from_bytes(patch).0;
    assert_eq!(send(&c, Method::PATCH, item, patch).await.0, StatusCode::OK);
    c.action = Action::Delete(id);
    c.operation_id = "ef".repeat(32);
    c.payload = model::ChunkId::from_bytes(b"").0;
    assert!(!send(&c, Method::DELETE, item, b"").await.0.is_success());
    c.expected_revision = Some(2);
    assert_eq!(send(&c, Method::DELETE, item, b"").await.0, StatusCode::OK);
    stack.shutdown().await;
}
