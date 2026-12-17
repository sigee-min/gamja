//! Real-gateway end-to-end tests for exact CoW member branch authorization (`gamja:BranchId`)
//! across `gamja-gw-s3` and `gamja-gw-table` through `EdgeUnderTest`.
#![cfg(test)]

use crate::cluster::{self, LeafIssuer};
use crate::stack_support::ensure_auth_tables;
use auth::{
    authz::{ActorAuthority, UpsertNamespaceInput, UpsertRoleInput},
    sigv4::{SigV4Credentials, UNSIGNED_PAYLOAD, sha256_hex, sign_request, sign_v4},
};
use contracts::{
    branch::{AsOfPoint, BranchOwner},
    branch_stack::{CreateStackReq, MemberService, MemberSpec, StackAuthContext, StackBranchPort},
    headers,
    table::PlatformTableClient,
};
use gamja_agent::test_support::replicated_pair;
use gamja_edge::{config::UpstreamTarget, router::EdgeRole, test_support::EdgeUnderTest};
use gamja_gw_s3::{S3GatewayConfig, S3GatewayNode};
use gamja_gw_table::{TableGatewayConfig, TableGatewayNode};
use gateway_kit::http::PeerRole;
use http::{HeaderMap, HeaderName, HeaderValue, Request};
use model::time::{format_amz_date_utc, now_ms, now_secs};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use transport::{
    http_client::{Bytes, HttpClient, HttpClientConfig, HttpRequest},
    public_client::credentials::Credentials,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const REGION: &str = "us-east-1";

fn pct_encode(v: &str) -> String {
    v.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

fn presigned_s3_get(
    host: &str,
    path: &str,
    creds: &Credentials,
    signed_branch: Option<&str>,
    now: u64,
) -> String {
    let amz_date = format_amz_date_utc(now);
    let date = &amz_date[..8];
    let scope = format!("{date}/{REGION}/s3/aws4_request");
    let signed_headers = if signed_branch.is_some() {
        format!("host;{}", headers::BRANCH)
    } else {
        "host".to_owned()
    };
    let mut params = BTreeMap::from([
        ("X-Amz-Algorithm", "AWS4-HMAC-SHA256".to_owned()),
        (
            "X-Amz-Credential",
            format!("{}/{scope}", creds.access_key_id),
        ),
        ("X-Amz-Date", amz_date.clone()),
        ("X-Amz-Expires", "120".to_owned()),
        ("X-Amz-SignedHeaders", signed_headers.clone()),
    ]);
    if let Some(tok) = &creds.session_token {
        params.insert("X-Amz-Security-Token", tok.expose_secret().to_owned());
    }
    let query = params
        .into_iter()
        .map(|(k, v)| format!("{}={}", pct_encode(k), pct_encode(&v)))
        .collect::<Vec<_>>()
        .join("&");
    let canonical_headers = if let Some(branch) = signed_branch {
        format!("host:{host}\n{}:{branch}\n", headers::BRANCH)
    } else {
        format!("host:{host}\n")
    };
    let canonical =
        format!("GET\n{path}\n{query}\n{canonical_headers}\n{signed_headers}\n{UNSIGNED_PAYLOAD}");
    let sts = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical.as_bytes())
    );
    let k_date = model::crypto::hmac_sha256(
        format!("AWS4{}", creds.secret_access_key.expose_secret()).as_bytes(),
        date.as_bytes(),
    );
    let k_region = model::crypto::hmac_sha256(&k_date, REGION.as_bytes());
    let k_service = model::crypto::hmac_sha256(&k_region, b"s3");
    let k_signing = model::crypto::hmac_sha256(&k_service, b"aws4_request");
    let sig = model::hex::encode(&model::crypto::hmac_sha256(&k_signing, sts.as_bytes()));
    format!("{path}?{query}&X-Amz-Signature={sig}")
}

struct S3Req<'a> {
    method: &'a str,
    path: &'a str,
    body: &'a [u8],
    signed: &'a [(&'a str, &'a str)],
    unsigned: &'a [(&'a str, &'a str)],
}

async fn send_signed_s3(
    client: &HttpClient,
    edge_addr: SocketAddr,
    creds: &Credentials,
    spec: S3Req<'_>,
) -> TestResult<(u16, Vec<u8>)> {
    let url = format!("http://{edge_addr}{}", spec.path);
    let mut req = Request::builder()
        .method(spec.method)
        .uri(&url)
        .header("host", edge_addr.to_string())
        .body(Bytes::copy_from_slice(spec.body))?;
    for &(k, v) in spec.signed {
        req.headers_mut().append(
            HeaderName::from_bytes(k.as_bytes())?,
            HeaderValue::from_str(v)?,
        );
    }
    sign_request(&mut req, creds, REGION, "s3", now_secs())?;
    for &(k, v) in spec.unsigned {
        req.headers_mut().append(
            HeaderName::from_bytes(k.as_bytes())?,
            HeaderValue::from_str(v)?,
        );
    }
    let http_req = HttpRequest {
        method: req.method().clone(),
        url,
        headers: req.headers().clone(),
        body: req.into_body(),
        timeout: Some(Duration::from_secs(15)),
        max_response_bytes: Some(4 * 1024 * 1024),
    };
    let resp = client.send(http_req).await?;
    Ok((resp.status.as_u16(), resp.body.to_vec()))
}

async fn send_presigned_s3_get(
    client: &HttpClient,
    edge_addr: SocketAddr,
    path_and_query: &str,
    extra_headers: &[(&str, &str)],
) -> TestResult<(u16, Vec<u8>)> {
    let url = format!("http://{edge_addr}{path_and_query}");
    let mut hdrs = HeaderMap::new();
    hdrs.insert("host", HeaderValue::from_str(&edge_addr.to_string())?);
    for &(k, v) in extra_headers {
        hdrs.append(
            HeaderName::from_bytes(k.as_bytes())?,
            HeaderValue::from_str(v)?,
        );
    }
    let resp = client
        .send(HttpRequest {
            method: http::Method::GET,
            url,
            headers: hdrs,
            body: Bytes::new(),
            timeout: Some(Duration::from_secs(15)),
            max_response_bytes: Some(4 * 1024 * 1024),
        })
        .await?;
    Ok((resp.status.as_u16(), resp.body.to_vec()))
}

async fn send_signed_ddb(
    client: &HttpClient,
    edge_addr: SocketAddr,
    creds: &Credentials,
    target: &str,
    body: &Value,
) -> TestResult<(u16, Value)> {
    let url = format!("http://{edge_addr}/");
    let raw = serde_json::to_vec(body)?;
    let mut req = Request::builder()
        .method("POST")
        .uri(&url)
        .header("host", edge_addr.to_string())
        .header("content-type", "application/x-amz-json-1.0")
        .header(headers::amz::TARGET, target)
        .body(Bytes::from(raw))?;
    sign_request(&mut req, creds, REGION, "dynamodb", now_secs())?;
    let resp = client
        .send(HttpRequest {
            method: req.method().clone(),
            url,
            headers: req.headers().clone(),
            body: req.into_body(),
            timeout: Some(Duration::from_secs(15)),
            max_response_bytes: Some(4 * 1024 * 1024),
        })
        .await?;
    let parsed = serde_json::from_slice(&resp.body).unwrap_or(Value::Null);
    Ok((resp.status.as_u16(), parsed))
}

async fn send_custom_sigv4_ddb(
    client: &HttpClient,
    edge_addr: SocketAddr,
    creds: &Credentials,
    target: &str,
    body: &Value,
    unsigned_payload: bool,
    sign_target_header: bool,
) -> TestResult<(u16, Value)> {
    let url = format!("http://{edge_addr}/");
    let raw = serde_json::to_vec(body)?;
    let amz_date = format_amz_date_utc(now_secs());
    let host = edge_addr.to_string();
    let payload_hash = if unsigned_payload {
        UNSIGNED_PAYLOAD.to_owned()
    } else {
        sha256_hex(&raw)
    };
    let mut signed_pairs = vec![
        ("host", host.as_str()),
        (headers::amz::DATE, amz_date.as_str()),
    ];
    let token = creds
        .session_token
        .as_ref()
        .map(|s| s.expose_secret().to_owned());
    if let Some(ref tok) = token {
        signed_pairs.push((headers::amz::SECURITY_TOKEN, tok.as_str()));
    }
    if sign_target_header {
        signed_pairs.push((headers::amz::TARGET, target));
    }
    let auth_header = sign_v4(
        SigV4Credentials {
            access_key: &creds.access_key_id,
            secret_key: creds.secret_access_key.expose_secret(),
            region: REGION,
            service: "dynamodb",
        },
        "POST",
        "/",
        "",
        &signed_pairs,
        &amz_date,
        &payload_hash,
    );
    let mut hdrs = HeaderMap::new();
    hdrs.insert("host", HeaderValue::from_str(&host)?);
    hdrs.insert(
        "content-type",
        HeaderValue::from_static("application/x-amz-json-1.0"),
    );
    hdrs.insert(headers::amz::DATE, HeaderValue::from_str(&amz_date)?);
    hdrs.insert(headers::amz::TARGET, HeaderValue::from_str(target)?);
    hdrs.insert(
        headers::amz::CONTENT_SHA256,
        HeaderValue::from_str(&payload_hash)?,
    );
    if let Some(ref tok) = token {
        hdrs.insert(headers::amz::SECURITY_TOKEN, HeaderValue::from_str(tok)?);
    }
    hdrs.insert("authorization", HeaderValue::from_str(&auth_header)?);
    let resp = client
        .send(HttpRequest {
            method: http::Method::POST,
            url,
            headers: hdrs,
            body: Bytes::from(raw),
            timeout: Some(Duration::from_secs(15)),
            max_response_bytes: Some(4 * 1024 * 1024),
        })
        .await?;
    let parsed = serde_json::from_slice(&resp.body).unwrap_or(Value::Null);
    Ok((resp.status.as_u16(), parsed))
}

async fn assume_role_creds(
    authority: &Arc<auth::Authority>,
    admin_cookie: &str,
    admin_csrf: &str,
    name: &str,
    inline_policy: Value,
) -> TestResult<Credentials> {
    let actor = ActorAuthority::root();
    let store = authority.authz_store();
    let key = authority
        .create_static_key(
            admin_cookie,
            admin_csrf,
            auth::static_key::CreateStaticKeyRequest {
                name: name.into(),
                description: "branch authz e2e".into(),
                namespace: None,
                role_arn: None,
                policy_json: Some(
                    json!({
                        "Version": "2012-10-17",
                        "Statement": [{
                            "Effect": "Allow",
                            "Action": contracts::iam_actions::sts::ASSUME_ROLE,
                            "Resource": "*"
                        }]
                    })
                    .to_string(),
                ),
                expires_at: None,
            },
        )
        .await?;
    let role_arn = contracts::authz::Arn::iam_role("root", name).to_gamja_arn();
    store.upsert_role(
        &actor,
        UpsertRoleInput {
            namespace: "root".into(),
            name: name.into(),
            description: None,
            trust_policy_json: json!({
                "Version": "2012-10-17",
                "Statement": [{
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": contracts::iam_actions::sts::ASSUME_ROLE
                }]
            })
            .to_string(),
            inline_policy_json: Some(inline_policy.to_string()),
            attached_policies: Vec::new(),
            permission_boundary: None,
            max_session_secs: 3600,
            allow_console_admin: false,
            enabled: true,
        },
    )?;
    let session = authority.signing_session(&key.access_key).await?.unwrap();
    let sts = authority
        .assume_role_with_session(
            &key.access_key,
            &session,
            auth::sts::assume::AssumeRoleRequest {
                role_arn: &role_arn,
                role_session_name: name,
                duration_seconds: Some(900),
                ..Default::default()
            },
        )
        .await?
        .credentials;
    Ok(Credentials {
        access_key_id: sts.access_key_id,
        secret_access_key: sts.secret_access_key,
        session_token: Some(sts.session_token.into()),
        expires_at: Some(sts.expiration),
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gateway_enforces_exact_member_branch_identity_for_s3_and_table() -> TestResult {
    let dir = tempfile::tempdir()?;
    let (ctrl, ca_root, _seed) = cluster::controller(&dir)?;
    let pki = LeafIssuer::new(dir.path(), &ca_root, 700);
    let bind = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let pki_agent = pki.write_leaf(PeerRole::Agent, "agent-1")?;
    let mut agent_cfg = replicated_pair::k4_agent_cfg(
        "agent-1",
        "rack-a",
        &dir.path().join("data"),
        bind,
        false,
        32,
    );
    agent_cfg.cluster = None;
    agent_cfg.security.tls_dir = Some(pki_agent.clone());
    let agent = gamja_agent::AgentNode::start(agent_cfg)?;
    let agent_addr = agent.rpc_addr();

    let (cert, key) = pki.material(PeerRole::Controller, "ctrl-1")?;
    let peer_pool = transport::DirectPeerPool::new_mtls(pki.ca_bytes(), &cert, &key)?;
    let platform = PlatformTableClient::from_unified(Arc::new(
        peer_pool
            .table_client(agent_addr, Duration::from_secs(30))?
            .with_platform(),
    ));
    ensure_auth_tables(&platform)?;

    let origin = "http://127.0.0.1:9000";
    let password = "Branch-Authz-Admin-Password-1234!";
    let mut auth_cfg = auth::Config::new(origin)?;
    auth_cfg.network.allow_insecure_loopback = true;
    auth_cfg.providers.bootstrap_admin_password = Some(password.to_owned().into());
    let authority = auth::Authority::new(platform, auth_cfg).await?;
    let admin = authority
        .local_login(
            Ipv4Addr::LOCALHOST.into(),
            "admin",
            password.to_owned().into(),
        )
        .await?;
    authority.authz_store().upsert_namespace(
        &ActorAuthority::root(),
        UpsertNamespaceInput {
            namespace: "root".into(),
            display_name: None,
            description: None,
            boundary_policy_json: None,
        },
    )?;

    let mut s3_cfg = S3GatewayConfig::default();
    let mut table_cfg = TableGatewayConfig::default();
    for (base, auth_set, role, name) in [
        (
            &mut s3_cfg.base,
            &mut s3_cfg.access.auth,
            PeerRole::GatewayS3,
            "gw-s3-1",
        ),
        (
            &mut table_cfg.base,
            &mut table_cfg.auth,
            PeerRole::GatewayTable,
            "gw-table-1",
        ),
    ] {
        base.bind = bind;
        base.metrics_bind = None;
        base.bootstrap = Some(transport::BootstrapSettings {
            agent_addr: Some(agent_addr.to_string()),
            tls_dir: Some(pki.write_leaf(role, name)?),
            ..Default::default()
        });
        auth_set.public_origin = origin.into();
        auth_set.allow_insecure_loopback = true;
    }

    let s3 = S3GatewayNode::start(s3_cfg).await?;
    let table = TableGatewayNode::start(table_cfg).await?;
    let edge = EdgeUnderTest::start(
        EdgeRole::Data,
        pki.tls_slot(PeerRole::Edge, "edge-1")?,
        |up| {
            up.gw_s3 = UpstreamTarget::new(s3.s3_addr().to_string(), "localhost");
            up.gw_table = UpstreamTarget::new(table.http_addr().to_string(), "localhost");
        },
    )
    .await;
    let edge_addr = edge.addr;
    let http = HttpClient::new(HttpClientConfig::default())?;

    let unscoped = assume_role_creds(
        &authority,
        &admin.cookie,
        &admin.csrf_token,
        "unscoped-app",
        json!({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": "*",
                "Resource": "*"
            }]
        }),
    )
    .await?;

    // --- Seed physical buckets and tables on `main` via unscoped role ---
    for bucket in ["orders-assets", "other-assets"] {
        let path = format!("/{bucket}");
        let (st, _) = send_signed_s3(
            &http,
            edge_addr,
            &unscoped,
            S3Req {
                method: "PUT",
                path: &path,
                body: &[],
                signed: &[],
                unsigned: &[],
            },
        )
        .await?;
        assert_eq!(st, 200, "create bucket {bucket}");
    }
    assert_eq!(
        send_signed_s3(
            &http,
            edge_addr,
            &unscoped,
            S3Req {
                method: "PUT",
                path: "/orders-assets/seed.txt",
                body: b"main-seed",
                signed: &[],
                unsigned: &[],
            },
        )
        .await?
        .0,
        200
    );
    assert_eq!(
        send_signed_s3(
            &http,
            edge_addr,
            &unscoped,
            S3Req {
                method: "PUT",
                path: "/other-assets/secret.txt",
                body: b"other-main-secret",
                signed: &[],
                unsigned: &[],
            },
        )
        .await?
        .0,
        200
    );

    for tbl in ["orders", "audit"] {
        let (st, resp) = send_signed_ddb(
            &http,
            edge_addr,
            &unscoped,
            "DynamoDB_20120810.CreateTable",
            &json!({
                "TableName": tbl,
                "AttributeDefinitions": [{"AttributeName": "pk", "AttributeType": "S"}],
                "KeySchema": [{"AttributeName": "pk", "KeyType": "HASH"}],
                "BillingMode": "PAY_PER_REQUEST"
            }),
        )
        .await?;
        assert_eq!(st, 200, "create table {tbl}: {resp}");
    }
    assert_eq!(
        send_signed_ddb(
            &http,
            edge_addr,
            &unscoped,
            "DynamoDB_20120810.PutItem",
            &json!({"TableName": "orders", "Item": {"pk": {"S": "o1"}, "val": {"S": "main-v1"}}}),
        )
        .await?
        .0,
        200
    );
    assert_eq!(
        send_signed_ddb(
            &http,
            edge_addr,
            &unscoped,
            "DynamoDB_20120810.PutItem",
            &json!({"TableName": "audit", "Item": {"pk": {"S": "a1"}, "val": {"S": "audit-main"}}}),
        )
        .await?
        .0,
        200
    );

    // Record a real as-of timestamp before creating branches.
    let as_of_ts = now_ms();
    let ms_router = agent.microstore_router();
    tokio::task::spawn_blocking(move || -> model::Result<()> {
        for shard in ms_router.shards().iter() {
            let _ = shard.branch_store().record_timestamp(as_of_ts)?;
        }
        Ok(())
    })
    .await??;

    // Create real CoW stack branches via the production StackBranch saga so member BranchIds
    // match the exact `stk/<stack_id>/<service>/<idx>` contract used by branch deploy.
    let (console_cert, console_key) = pki.material(PeerRole::Console, "console-1")?;
    let console_pool =
        transport::DirectPeerPool::new_mtls(pki.ca_bytes(), &console_cert, &console_key)?;
    let bcli = console_pool.branch_client(agent_addr, Duration::from_secs(10))?;
    let auth_ctx = StackAuthContext::new("admin", BranchOwner::local_admin(), REGION);
    let create_stack =
        |name: &str, members: Vec<MemberSpec>| -> TestResult<contracts::branch_stack::StackRef> {
            bcli.create(
                &auth_ctx,
                CreateStackReq {
                    name: name.into(),
                    as_of: AsOfPoint::Latest,
                    members,
                    creation_token: Some(format!("branch-authz-{name}")),
                },
            )
            .map_err(|e| format!("create stack {name}: {e:?}").into())
        };
    let stack_a = create_stack(
        "branch-a",
        vec![
            MemberSpec::new(MemberService::S3, "orders-assets"),
            MemberSpec::new(MemberService::S3, "other-assets"),
            MemberSpec::new(MemberService::Table, "orders"),
            MemberSpec::new(MemberService::Table, "audit"),
        ],
    )?;
    let stack_sib = create_stack(
        "branch-sib",
        vec![
            MemberSpec::new(MemberService::S3, "orders-assets"),
            MemberSpec::new(MemberService::Table, "orders"),
        ],
    )?;
    let member_id = |stack: &contracts::branch_stack::StackRef, svc: MemberService, res: &str| {
        stack
            .members
            .iter()
            .find(|m| m.service == svc && m.resource == res)
            .expect("stack member")
            .branch_id
            .clone()
    };
    let s3_branch_a_owned = member_id(&stack_a, MemberService::S3, "orders-assets");
    let s3_branch_other_owned = member_id(&stack_a, MemberService::S3, "other-assets");
    let tbl_branch_a_owned = member_id(&stack_a, MemberService::Table, "orders");
    let tbl_branch_other_owned = member_id(&stack_a, MemberService::Table, "audit");
    let s3_branch_sib_owned = member_id(&stack_sib, MemberService::S3, "orders-assets");
    let tbl_branch_sib_owned = member_id(&stack_sib, MemberService::Table, "orders");
    let s3_branch_a = s3_branch_a_owned.as_str();
    let s3_branch_other = s3_branch_other_owned.as_str();
    let tbl_branch_a = tbl_branch_a_owned.as_str();
    let tbl_branch_other = tbl_branch_other_owned.as_str();
    let s3_branch_sib = s3_branch_sib_owned.as_str();
    let tbl_branch_sib = tbl_branch_sib_owned.as_str();

    // Intentionally grant wildcard Action:"*" constrained ONLY by exact gamja:BranchId to prove
    // that unsupported actions, multi-resource ops, historical reads, and foreign branches are
    // denied by the gateway authorization boundary itself.
    let scoped = assume_role_creds(
        &authority,
        &admin.cookie,
        &admin.csrf_token,
        "branch-scoped-app",
        json!({
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": "*",
                    "Resource": [
                        "arn:gamja:s3:::orders-assets",
                        "arn:gamja:s3:::orders-assets/*",
                        "arn:gamja:s3:::other-assets",
                        "arn:gamja:s3:::other-assets/*"
                    ],
                    "Condition": {
                        "StringEquals": { "gamja:BranchId": s3_branch_a }
                    }
                },
                {
                    "Effect": "Allow",
                    "Action": "*",
                    "Resource": [
                        "arn:gamja:dynamodb:*:root:table/orders",
                        "arn:gamja:dynamodb:*:root:table/audit"
                    ],
                    "Condition": {
                        "StringEquals": { "gamja:BranchId": tbl_branch_a }
                    }
                }
            ]
        }),
    )
    .await?;

    // Seed sibling branch data via unscoped role so we can prove zero sibling leakage/mutation.
    assert_eq!(
        send_signed_s3(
            &http,
            edge_addr,
            &unscoped,
            S3Req {
                method: "PUT",
                path: "/orders-assets/sibling.txt",
                body: b"sibling-s3-data",
                signed: &[(headers::BRANCH, s3_branch_sib)],
                unsigned: &[],
            },
        )
        .await?
        .0,
        200
    );
    assert_eq!(
        send_signed_ddb(
            &http,
            edge_addr,
            &unscoped,
            "DynamoDB_20120810.PutItem",
            &json!({
                "TableName": "orders",
                "BranchName": tbl_branch_sib,
                "Item": {"pk": {"S": "sib"}, "val": {"S": "sibling-tbl-data"}}
            }),
        )
        .await?
        .0,
        200
    );

    // =========================================================================
    // PART 1: S3 GATEWAY ENFORCEMENT
    // =========================================================================

    // 1.1 Matching branch allowed (PUT, GET, HEAD, LIST, DELETE, bulk DeleteObjects, presigned GET).
    assert_eq!(
        send_signed_s3(
            &http,
            edge_addr,
            &scoped,
            S3Req {
                method: "PUT",
                path: "/orders-assets/branch-only.txt",
                body: b"branch-a-payload",
                signed: &[(headers::BRANCH, s3_branch_a)],
                unsigned: &[],
            },
        )
        .await?
        .0,
        200
    );
    let (st, body) = send_signed_s3(
        &http,
        edge_addr,
        &scoped,
        S3Req {
            method: "GET",
            path: "/orders-assets/branch-only.txt",
            body: &[],
            signed: &[(headers::BRANCH, s3_branch_a)],
            unsigned: &[],
        },
    )
    .await?;
    assert_eq!(st, 200);
    assert_eq!(body, b"branch-a-payload");

    let (st, seed_body) = send_signed_s3(
        &http,
        edge_addr,
        &scoped,
        S3Req {
            method: "GET",
            path: "/orders-assets/seed.txt",
            body: &[],
            signed: &[(headers::BRANCH, s3_branch_a)],
            unsigned: &[],
        },
    )
    .await?;
    assert_eq!(st, 200);
    assert_eq!(seed_body, b"main-seed");

    assert_eq!(
        send_signed_s3(
            &http,
            edge_addr,
            &scoped,
            S3Req {
                method: "HEAD",
                path: "/orders-assets/branch-only.txt",
                body: &[],
                signed: &[(headers::BRANCH, s3_branch_a)],
                unsigned: &[],
            },
        )
        .await?
        .0,
        200
    );
    let (st, list_xml) = send_signed_s3(
        &http,
        edge_addr,
        &scoped,
        S3Req {
            method: "GET",
            path: "/orders-assets?list-type=2",
            body: &[],
            signed: &[(headers::BRANCH, s3_branch_a)],
            unsigned: &[],
        },
    )
    .await?;
    assert_eq!(st, 200);
    let list_text = String::from_utf8_lossy(&list_xml);
    assert!(list_text.contains("<Key>branch-only.txt</Key>"));
    assert!(list_text.contains("<Key>seed.txt</Key>"));
    assert!(!list_text.contains("sibling.txt"));

    // Presigned GET with x-gamja-branch signed -> allowed on matching branch.
    let presigned_ok = presigned_s3_get(
        &edge_addr.to_string(),
        "/orders-assets/branch-only.txt",
        &scoped,
        Some(s3_branch_a),
        now_secs(),
    );
    let (st, pre_body) = send_presigned_s3_get(
        &http,
        edge_addr,
        &presigned_ok,
        &[(headers::BRANCH, s3_branch_a)],
    )
    .await?;
    assert_eq!(st, 200);
    assert_eq!(pre_body, b"branch-a-payload");

    // Bulk DeleteObjects on matching branch deletes only branch overlay entries, leaving main intact.
    assert_eq!(
        send_signed_s3(
            &http,
            edge_addr,
            &scoped,
            S3Req {
                method: "PUT",
                path: "/orders-assets/bulk-1.txt",
                body: b"b1",
                signed: &[(headers::BRANCH, s3_branch_a)],
                unsigned: &[],
            },
        )
        .await?
        .0,
        200
    );
    let del_xml = b"<Delete><Object><Key>bulk-1.txt</Key></Object><Object><Key>seed.txt</Key></Object></Delete>";
    let (st, del_resp) = send_signed_s3(
        &http,
        edge_addr,
        &scoped,
        S3Req {
            method: "POST",
            path: "/orders-assets?delete=",
            body: del_xml,
            signed: &[(headers::BRANCH, s3_branch_a)],
            unsigned: &[],
        },
    )
    .await?;
    assert_eq!(
        st,
        200,
        "bulk delete on branch: {}",
        String::from_utf8_lossy(&del_resp)
    );
    let del_text = String::from_utf8_lossy(&del_resp);
    assert!(del_text.contains("<Key>bulk-1.txt</Key>"), "{del_text}");
    assert!(del_text.contains("<Key>seed.txt</Key>"), "{del_text}");
    assert!(!del_text.contains("<Error>"), "{del_text}");

    assert_eq!(
        send_signed_s3(
            &http,
            edge_addr,
            &scoped,
            S3Req {
                method: "DELETE",
                path: "/orders-assets/branch-only.txt",
                body: &[],
                signed: &[(headers::BRANCH, s3_branch_a)],
                unsigned: &[],
            },
        )
        .await?
        .0,
        204
    );

    // 1.2 Warm-cache denials: missing, main, sibling, foreign, unknown, malformed, unsigned,
    // presigned unsigned/tampered, historical as-of, copy mixing, and unsupported control ops.
    for (label, method, path, body, signed_hdrs, unsigned_hdrs, expected_status) in [
        (
            "missing selector GET",
            "GET",
            "/orders-assets/seed.txt",
            b"".as_slice(),
            &[][..],
            &[][..],
            403,
        ),
        (
            "missing selector PUT",
            "PUT",
            "/orders-assets/leak.txt",
            b"leak",
            &[][..],
            &[][..],
            403,
        ),
        (
            "main selector GET",
            "GET",
            "/orders-assets/seed.txt",
            b"",
            &[(headers::BRANCH, "main")][..],
            &[][..],
            403,
        ),
        (
            "main selector PUT",
            "PUT",
            "/orders-assets/leak.txt",
            b"leak",
            &[(headers::BRANCH, "main")][..],
            &[][..],
            403,
        ),
        (
            "sibling selector GET",
            "GET",
            "/orders-assets/sibling.txt",
            b"",
            &[(headers::BRANCH, s3_branch_sib)][..],
            &[][..],
            403,
        ),
        (
            "sibling selector PUT",
            "PUT",
            "/orders-assets/sibling-leak.txt",
            b"leak",
            &[(headers::BRANCH, s3_branch_sib)][..],
            &[][..],
            403,
        ),
        (
            "foreign bucket with s3_branch_a",
            "GET",
            "/other-assets/secret.txt",
            b"",
            &[(headers::BRANCH, s3_branch_a)][..],
            &[][..],
            403,
        ),
        (
            "foreign branch on orders-assets",
            "GET",
            "/orders-assets/seed.txt",
            b"",
            &[(headers::BRANCH, s3_branch_other)][..],
            &[][..],
            403,
        ),
        (
            "table branch sent to S3",
            "GET",
            "/orders-assets/seed.txt",
            b"",
            &[(headers::BRANCH, tbl_branch_a)][..],
            &[][..],
            403,
        ),
        (
            "unknown branch",
            "GET",
            "/orders-assets/seed.txt",
            b"",
            &[(headers::BRANCH, "stk/unknown/s3/99")][..],
            &[][..],
            403,
        ),
        (
            "malformed branch",
            "GET",
            "/orders-assets/seed.txt",
            b"",
            &[(headers::BRANCH, "bad branch")][..],
            &[][..],
            400,
        ),
        (
            "duplicate branch header",
            "GET",
            "/orders-assets/seed.txt",
            b"",
            &[
                (headers::BRANCH, s3_branch_a),
                (headers::BRANCH, s3_branch_a),
            ][..],
            &[][..],
            400,
        ),
        (
            "unsigned branch header GET",
            "GET",
            "/orders-assets/seed.txt",
            b"",
            &[][..],
            &[(headers::BRANCH, s3_branch_a)][..],
            403,
        ),
        (
            "unsigned branch header PUT",
            "PUT",
            "/orders-assets/unsigned-leak.txt",
            b"leak",
            &[][..],
            &[(headers::BRANCH, s3_branch_a)][..],
            403,
        ),
        (
            "cross-bucket copy mixing main into branch",
            "PUT",
            "/orders-assets/copied.txt",
            b"",
            &[
                (headers::BRANCH, s3_branch_a),
                (headers::amz::COPY_SOURCE, "/other-assets/secret.txt"),
            ][..],
            &[][..],
            403,
        ),
        (
            "same-bucket copy unsupported under branch grant",
            "PUT",
            "/orders-assets/copied.txt",
            b"",
            &[
                (headers::BRANCH, s3_branch_a),
                (headers::amz::COPY_SOURCE, "/orders-assets/seed.txt"),
            ][..],
            &[][..],
            403,
        ),
        (
            "HeadBucket unsupported even though s3:ListBucket",
            "HEAD",
            "/orders-assets",
            b"",
            &[(headers::BRANCH, s3_branch_a)][..],
            &[][..],
            403,
        ),
        (
            "DeleteBucket unsupported",
            "DELETE",
            "/orders-assets",
            b"",
            &[(headers::BRANCH, s3_branch_a)][..],
            &[][..],
            403,
        ),
        (
            "GetBucketPolicy unsupported",
            "GET",
            "/orders-assets?policy=",
            b"",
            &[(headers::BRANCH, s3_branch_a)][..],
            &[][..],
            403,
        ),
        (
            "ListMultipartUploads unsupported",
            "GET",
            "/orders-assets?uploads=",
            b"",
            &[(headers::BRANCH, s3_branch_a)][..],
            &[][..],
            403,
        ),
    ] {
        let (st, resp) = send_signed_s3(
            &http,
            edge_addr,
            &scoped,
            S3Req {
                method,
                path,
                body,
                signed: signed_hdrs,
                unsigned: unsigned_hdrs,
            },
        )
        .await?;
        assert_eq!(
            st,
            expected_status,
            "S3 case '{label}': {}",
            String::from_utf8_lossy(&resp)
        );
    }

    // Historical as-of read on matching branch denied.
    let as_of_str = as_of_ts.to_string();
    let (st, _) = send_signed_s3(
        &http,
        edge_addr,
        &scoped,
        S3Req {
            method: "GET",
            path: "/orders-assets/seed.txt",
            body: &[],
            signed: &[
                (headers::BRANCH, s3_branch_a),
                (headers::AS_OF, as_of_str.as_str()),
            ],
            unsigned: &[],
        },
    )
    .await?;
    assert_eq!(st, 403, "S3 historical as-of read must be denied");

    // Presigned GET with unsigned x-gamja-branch -> denied (403).
    let presigned_unsigned = presigned_s3_get(
        &edge_addr.to_string(),
        "/orders-assets/seed.txt",
        &scoped,
        None,
        now_secs(),
    );
    let (st, _) = send_presigned_s3_get(
        &http,
        edge_addr,
        &presigned_unsigned,
        &[(headers::BRANCH, s3_branch_a)],
    )
    .await?;
    assert_eq!(
        st, 403,
        "presigned GET with unsigned x-gamja-branch must be denied"
    );

    // Presigned GET with tampered x-gamja-branch -> rejected by signature check (403).
    let (st, _) = send_presigned_s3_get(
        &http,
        edge_addr,
        &presigned_ok,
        &[(headers::BRANCH, s3_branch_sib)],
    )
    .await?;
    assert_eq!(
        st, 403,
        "presigned GET with tampered x-gamja-branch must be denied"
    );

    // 1.3 Unscoped role behaves identically to before (main, unsigned branch header, HeadBucket, CopyObject).
    assert_eq!(
        send_signed_s3(
            &http,
            edge_addr,
            &unscoped,
            S3Req {
                method: "HEAD",
                path: "/orders-assets",
                body: &[],
                signed: &[],
                unsigned: &[],
            },
        )
        .await?
        .0,
        200
    );
    let (st, unsigned_unscoped) = send_signed_s3(
        &http,
        edge_addr,
        &unscoped,
        S3Req {
            method: "GET",
            path: "/orders-assets/sibling.txt",
            body: &[],
            signed: &[],
            unsigned: &[(headers::BRANCH, s3_branch_sib)],
        },
    )
    .await?;
    assert_eq!(st, 200);
    assert_eq!(unsigned_unscoped, b"sibling-s3-data");
    assert_eq!(
        send_signed_s3(
            &http,
            edge_addr,
            &unscoped,
            S3Req {
                method: "PUT",
                path: "/orders-assets/unscoped-copy.txt",
                body: &[],
                signed: &[(headers::amz::COPY_SOURCE, "/other-assets/secret.txt")],
                unsigned: &[],
            },
        )
        .await?
        .0,
        200
    );

    // 1.4 Main and sibling S3 data remain completely unchanged.
    let (st, main_seed) = send_signed_s3(
        &http,
        edge_addr,
        &unscoped,
        S3Req {
            method: "GET",
            path: "/orders-assets/seed.txt",
            body: &[],
            signed: &[],
            unsigned: &[],
        },
    )
    .await?;
    assert_eq!(st, 200);
    assert_eq!(main_seed, b"main-seed");
    for absent in [
        "/orders-assets/leak.txt",
        "/orders-assets/copied.txt",
        "/orders-assets/unsigned-leak.txt",
    ] {
        assert_eq!(
            send_signed_s3(
                &http,
                edge_addr,
                &unscoped,
                S3Req {
                    method: "GET",
                    path: absent,
                    body: &[],
                    signed: &[],
                    unsigned: &[],
                },
            )
            .await?
            .0,
            404,
            "{absent} must not exist on main"
        );
    }
    assert_eq!(
        send_signed_s3(
            &http,
            edge_addr,
            &unscoped,
            S3Req {
                method: "GET",
                path: "/orders-assets/sibling-leak.txt",
                body: &[],
                signed: &[(headers::BRANCH, s3_branch_sib)],
                unsigned: &[],
            },
        )
        .await?
        .0,
        404
    );

    // =========================================================================
    // PART 2: TABLE GATEWAY ENFORCEMENT
    // =========================================================================

    // 2.1 Matching branch allowed (PutItem, GetItem, UpdateItem, Query, Scan, DeleteItem).
    let (st, resp) = send_signed_ddb(
        &http,
        edge_addr,
        &scoped,
        "DynamoDB_20120810.PutItem",
        &json!({
            "TableName": "orders",
            "BranchName": tbl_branch_a,
            "Item": {"pk": {"S": "b1"}, "val": {"S": "branch-a"}}
        }),
    )
    .await?;
    assert_eq!(st, 200, "PutItem matching branch: {resp}");

    let (st, got) = send_signed_ddb(
        &http,
        edge_addr,
        &scoped,
        "DynamoDB_20120810.GetItem",
        &json!({
            "TableName": "orders",
            "BranchName": tbl_branch_a,
            "Key": {"pk": {"S": "b1"}}
        }),
    )
    .await?;
    assert_eq!(st, 200);
    assert_eq!(got["Item"]["val"]["S"], "branch-a");

    let (st, upd) = send_signed_ddb(
        &http,
        edge_addr,
        &scoped,
        "DynamoDB_20120810.UpdateItem",
        &json!({
            "TableName": "orders",
            "BranchName": tbl_branch_a,
            "Key": {"pk": {"S": "b1"}},
            "UpdateExpression": "SET val = :v",
            "ExpressionAttributeValues": {":v": {"S": "branch-a-v2"}},
            "ReturnValues": "ALL_NEW"
        }),
    )
    .await?;
    assert_eq!(st, 200, "UpdateItem matching branch: {upd}");
    assert_eq!(upd["Attributes"]["val"]["S"], "branch-a-v2");

    let (st, q) = send_signed_ddb(
        &http,
        edge_addr,
        &scoped,
        "DynamoDB_20120810.Query",
        &json!({
            "TableName": "orders",
            "BranchName": tbl_branch_a,
            "KeyConditionExpression": "pk = :p",
            "ExpressionAttributeValues": {":p": {"S": "b1"}}
        }),
    )
    .await?;
    assert_eq!(st, 200);
    assert_eq!(q["Count"], 1);

    let (st, sc) = send_signed_ddb(
        &http,
        edge_addr,
        &scoped,
        "DynamoDB_20120810.Scan",
        &json!({"TableName": "orders", "BranchName": tbl_branch_a}),
    )
    .await?;
    assert_eq!(st, 200);
    let scan_str = sc.to_string();
    assert!(scan_str.contains("branch-a-v2"));
    assert!(!scan_str.contains("sibling-tbl-data"));

    assert_eq!(
        send_signed_ddb(
            &http,
            edge_addr,
            &scoped,
            "DynamoDB_20120810.DeleteItem",
            &json!({
                "TableName": "orders",
                "BranchName": tbl_branch_a,
                "Key": {"pk": {"S": "b1"}}
            }),
        )
        .await?
        .0,
        200
    );

    // 2.2 Warm-cache denials: missing, main, sibling, foreign, unknown, malformed, historical,
    // multi-table batch/transact mixing, and unsupported DDL/control ops.
    // AWS DynamoDB JSON 1.0 returns HTTP 400 with `__type` distinguishing AccessDeniedException
    // from ValidationException.
    for (label, target, body, expected_type) in [
        (
            "missing BranchName GetItem",
            "DynamoDB_20120810.GetItem",
            json!({"TableName": "orders", "Key": {"pk": {"S": "o1"}}}),
            "AccessDeniedException",
        ),
        (
            "missing BranchName PutItem",
            "DynamoDB_20120810.PutItem",
            json!({"TableName": "orders", "Item": {"pk": {"S": "leak"}, "val": {"S": "x"}}}),
            "AccessDeniedException",
        ),
        (
            "main BranchName GetItem",
            "DynamoDB_20120810.GetItem",
            json!({"TableName": "orders", "BranchName": "main", "Key": {"pk": {"S": "o1"}}}),
            "AccessDeniedException",
        ),
        (
            "main BranchName PutItem",
            "DynamoDB_20120810.PutItem",
            json!({"TableName": "orders", "BranchName": "main", "Item": {"pk": {"S": "leak"}, "val": {"S": "x"}}}),
            "AccessDeniedException",
        ),
        (
            "sibling BranchName GetItem",
            "DynamoDB_20120810.GetItem",
            json!({"TableName": "orders", "BranchName": tbl_branch_sib, "Key": {"pk": {"S": "sib"}}}),
            "AccessDeniedException",
        ),
        (
            "sibling BranchName PutItem",
            "DynamoDB_20120810.PutItem",
            json!({"TableName": "orders", "BranchName": tbl_branch_sib, "Item": {"pk": {"S": "sib-leak"}, "val": {"S": "x"}}}),
            "AccessDeniedException",
        ),
        (
            "foreign table with tbl_branch_a",
            "DynamoDB_20120810.GetItem",
            json!({"TableName": "audit", "BranchName": tbl_branch_a, "Key": {"pk": {"S": "a1"}}}),
            "AccessDeniedException",
        ),
        (
            "foreign branch on orders",
            "DynamoDB_20120810.GetItem",
            json!({"TableName": "orders", "BranchName": tbl_branch_other, "Key": {"pk": {"S": "o1"}}}),
            "AccessDeniedException",
        ),
        (
            "S3 branch sent to Table",
            "DynamoDB_20120810.GetItem",
            json!({"TableName": "orders", "BranchName": s3_branch_a, "Key": {"pk": {"S": "o1"}}}),
            "AccessDeniedException",
        ),
        (
            "unknown branch",
            "DynamoDB_20120810.GetItem",
            json!({"TableName": "orders", "BranchName": "stk/unknown/table/99", "Key": {"pk": {"S": "o1"}}}),
            "AccessDeniedException",
        ),
        (
            "malformed branch",
            "DynamoDB_20120810.GetItem",
            json!({"TableName": "orders", "BranchName": "bad branch", "Key": {"pk": {"S": "o1"}}}),
            "ValidationException",
        ),
        (
            "historical AsOfMs read",
            "DynamoDB_20120810.GetItem",
            json!({"TableName": "orders", "BranchName": tbl_branch_a, "AsOfMs": as_of_ts, "Key": {"pk": {"S": "o1"}}}),
            "AccessDeniedException",
        ),
        (
            "BatchGetItem mixing orders and audit",
            "DynamoDB_20120810.BatchGetItem",
            json!({"BranchName": tbl_branch_a, "RequestItems": {"orders": {"Keys": [{"pk": {"S": "o1"}}]}, "audit": {"Keys": [{"pk": {"S": "a1"}}]}}}),
            "AccessDeniedException",
        ),
        (
            "BatchWriteItem mixing orders and audit",
            "DynamoDB_20120810.BatchWriteItem",
            json!({"BranchName": tbl_branch_a, "RequestItems": {"orders": [{"PutRequest": {"Item": {"pk": {"S": "batch-leak"}}}}], "audit": [{"PutRequest": {"Item": {"pk": {"S": "batch-leak"}}}}]}}),
            "AccessDeniedException",
        ),
        (
            "TransactGetItems mixing orders and audit",
            "DynamoDB_20120810.TransactGetItems",
            json!({"BranchName": tbl_branch_a, "TransactItems": [{"Get": {"TableName": "orders", "Key": {"pk": {"S": "o1"}}}}, {"Get": {"TableName": "audit", "Key": {"pk": {"S": "a1"}}}}]}),
            "AccessDeniedException",
        ),
        (
            "TransactWriteItems mixing orders and audit",
            "DynamoDB_20120810.TransactWriteItems",
            json!({"BranchName": tbl_branch_a, "TransactItems": [{"Put": {"TableName": "orders", "Item": {"pk": {"S": "tx-leak"}}}}, {"Put": {"TableName": "audit", "Item": {"pk": {"S": "tx-leak"}}}}]}),
            "AccessDeniedException",
        ),
        (
            "DescribeTable unsupported",
            "DynamoDB_20120810.DescribeTable",
            json!({"TableName": "orders", "BranchName": tbl_branch_a}),
            "AccessDeniedException",
        ),
        (
            "DeleteTable unsupported",
            "DynamoDB_20120810.DeleteTable",
            json!({"TableName": "orders", "BranchName": tbl_branch_a}),
            "AccessDeniedException",
        ),
        (
            "UpdateTable unsupported",
            "DynamoDB_20120810.UpdateTable",
            json!({"TableName": "orders", "BranchName": tbl_branch_a, "StreamSpecification": {"StreamEnabled": false}}),
            "AccessDeniedException",
        ),
    ] {
        let (st, resp) = send_signed_ddb(&http, edge_addr, &scoped, target, &body).await?;
        assert_eq!(st, 400, "Table case '{label}': {resp}");
        let err_type = resp["__type"].as_str().unwrap_or("");
        assert!(
            err_type.ends_with(expected_type),
            "Table case '{label}': expected {expected_type}, got {resp}"
        );
    }

    // Unsigned payload (x-amz-content-sha256: UNSIGNED-PAYLOAD) must NOT satisfy gamja:BranchId.
    let (st, resp) = send_custom_sigv4_ddb(
        &http,
        edge_addr,
        &scoped,
        "DynamoDB_20120810.GetItem",
        &json!({"TableName": "orders", "BranchName": tbl_branch_a, "Key": {"pk": {"S": "o1"}}}),
        true,
        true,
    )
    .await?;
    assert_eq!(st, 400, "Table UNSIGNED-PAYLOAD must be denied: {resp}");
    assert!(
        resp["__type"]
            .as_str()
            .unwrap_or("")
            .ends_with("AccessDeniedException"),
        "Table UNSIGNED-PAYLOAD expected AccessDeniedException: {resp}"
    );

    // Unsigned X-Amz-Target header must NOT satisfy gamja:BranchId.
    let (st, resp) = send_custom_sigv4_ddb(
        &http,
        edge_addr,
        &scoped,
        "DynamoDB_20120810.GetItem",
        &json!({"TableName": "orders", "BranchName": tbl_branch_a, "Key": {"pk": {"S": "o1"}}}),
        false,
        false,
    )
    .await?;
    assert_eq!(
        st, 400,
        "Table unsigned X-Amz-Target must be denied: {resp}"
    );
    assert!(
        resp["__type"]
            .as_str()
            .unwrap_or("")
            .ends_with("AccessDeniedException"),
        "Table unsigned X-Amz-Target expected AccessDeniedException: {resp}"
    );

    // 2.3 Unscoped role still works with UNSIGNED-PAYLOAD, DescribeTable, and TransactGetItems.
    let (st, resp) = send_custom_sigv4_ddb(
        &http,
        edge_addr,
        &unscoped,
        "DynamoDB_20120810.GetItem",
        &json!({"TableName": "orders", "BranchName": tbl_branch_sib, "Key": {"pk": {"S": "sib"}}}),
        true,
        true,
    )
    .await?;
    assert_eq!(st, 200, "unscoped UNSIGNED-PAYLOAD still allowed: {resp}");
    assert_eq!(resp["Item"]["val"]["S"], "sibling-tbl-data");

    assert_eq!(
        send_signed_ddb(
            &http,
            edge_addr,
            &unscoped,
            "DynamoDB_20120810.DescribeTable",
            &json!({"TableName": "orders"}),
        )
        .await?
        .0,
        200
    );

    // 2.4 Main and sibling Table data remain completely unchanged.
    let (st, main_orders) = send_signed_ddb(
        &http,
        edge_addr,
        &unscoped,
        "DynamoDB_20120810.Scan",
        &json!({"TableName": "orders"}),
    )
    .await?;
    assert_eq!(st, 200);
    assert_eq!(
        main_orders["Count"], 1,
        "main orders unchanged: {main_orders}"
    );
    assert_eq!(main_orders["Items"][0]["pk"]["S"], "o1");
    assert_eq!(main_orders["Items"][0]["val"]["S"], "main-v1");

    let (st, main_audit) = send_signed_ddb(
        &http,
        edge_addr,
        &unscoped,
        "DynamoDB_20120810.Scan",
        &json!({"TableName": "audit"}),
    )
    .await?;
    assert_eq!(st, 200);
    assert_eq!(main_audit["Count"], 1, "main audit unchanged: {main_audit}");
    assert_eq!(main_audit["Items"][0]["pk"]["S"], "a1");

    let (st, sib_orders) = send_signed_ddb(
        &http,
        edge_addr,
        &unscoped,
        "DynamoDB_20120810.GetItem",
        &json!({"TableName": "orders", "BranchName": tbl_branch_sib, "Key": {"pk": {"S": "sib-leak"}}}),
    )
    .await?;
    assert_eq!(st, 200);
    assert!(
        sib_orders.get("Item").is_none(),
        "sibling must not contain leaked item"
    );

    // Clean shutdown.
    edge.stop().await;
    s3.shutdown().await?;
    table.shutdown().await?;
    tokio::task::spawn_blocking(move || -> model::Result<()> {
        agent.shutdown()?;
        ctrl.shutdown()
    })
    .await??;
    Ok(())
}
