//! Shared IAM/STS key minting, SigV4 helpers, lease binding, and XML parsing for gateway-e2e.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use auth::{
    Authority,
    authz::{ActorAuthority, UpsertNamespaceInput, UpsertPolicyInput, UpsertRoleInput},
    sigv4::{SIGV4_ALGORITHM, derive_signing_key, sha256_hex, sign_request},
    static_key::CreateStaticKeyRequest,
    sts::assume::AssumeRoleRequest,
};
use contracts::{
    headers::STACK_MUTATION,
    stack_rpc::{Lease, StackTarget, publication},
};
use model::{
    Error,
    encoding::uri_encode,
    time::{format_amz_date, now_secs},
};
use std::net::SocketAddr;
use transport::{http_client::HttpRequest, public_client::credentials::Credentials};

const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

pub fn ensure_namespace(authority: &Authority, namespace: &str) {
    let _ = authority.authz_store().upsert_namespace(
        &ActorAuthority::root(),
        UpsertNamespaceInput {
            namespace: namespace.to_owned(),
            display_name: None,
            description: None,
            boundary_policy_json: None,
        },
    );
}

fn upsert_role_with_policy(
    authority: &Authority,
    namespace: &str,
    role_name: &str,
    trust_policy_json: &str,
    policy_json: &str,
) -> String {
    ensure_namespace(authority, namespace);
    let policy_name = format!("{role_name}-pol");
    authority
        .authz_store()
        .upsert_policy(
            &ActorAuthority::root(),
            UpsertPolicyInput {
                namespace: namespace.into(),
                name: policy_name.clone(),
                description: None,
                policy_json: policy_json.into(),
            },
        )
        .unwrap();
    authority
        .authz_store()
        .upsert_role(
            &ActorAuthority::root(),
            UpsertRoleInput {
                namespace: namespace.into(),
                name: role_name.into(),
                description: None,
                trust_policy_json: trust_policy_json.into(),
                attached_policies: vec![policy_name],
                inline_policy_json: None,
                permission_boundary: None,
                max_session_secs: 3600,
                allow_console_admin: false,
                enabled: true,
            },
        )
        .unwrap();
    authority.authorizer().invalidate_cache();
    format!("arn:gamja:iam::{namespace}:role/{role_name}")
}

const ASSUME_ANY_TRUST: &str = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"}]}"#;

pub async fn mint_akia_key_root(
    authority: &Authority,
    name: &str,
    policy_json: &str,
) -> (String, String) {
    let created = authority
        .create_static_key_as_root(CreateStaticKeyRequest {
            name: name.into(),
            description: "e2e test key".into(),
            namespace: Some("root".into()),
            role_arn: None,
            policy_json: Some(policy_json.into()),
            expires_at: None,
        })
        .await
        .unwrap();
    (
        created.access_key,
        created.secret_access_key.expose_secret().to_owned(),
    )
}

pub async fn mint_akia_creds_root(
    authority: &Authority,
    name: &str,
    policy_json: &str,
) -> Credentials {
    let (ak, sk) = mint_akia_key_root(authority, name, policy_json).await;
    Credentials {
        access_key_id: ak,
        secret_access_key: sk.into(),
        session_token: None,
        expires_at: None,
    }
}

pub async fn mint_akia_key_in_ns(
    authority: &Authority,
    namespace: &str,
    name: &str,
    policy_json: &str,
) -> (String, String) {
    let role_arn = upsert_role_with_policy(
        authority,
        namespace,
        &format!("{name}-role"),
        ASSUME_ANY_TRUST,
        policy_json,
    );
    let created = authority
        .create_static_key_as_root(CreateStaticKeyRequest {
            name: name.into(),
            description: "e2e test key".into(),
            namespace: Some(namespace.into()),
            role_arn: Some(role_arn),
            policy_json: None,
            expires_at: None,
        })
        .await
        .unwrap();
    (
        created.access_key,
        created.secret_access_key.expose_secret().to_owned(),
    )
}

pub async fn mint_asia_sts_creds_in_ns(
    authority: &Authority,
    namespace: &str,
    role_name: &str,
    policy_json: &str,
    session_name: &str,
) -> (String, String, String) {
    let role_arn = upsert_role_with_policy(
        authority,
        namespace,
        role_name,
        ASSUME_ANY_TRUST,
        policy_json,
    );
    let caller_policy = format!(
        r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":"sts:AssumeRole","Resource":"{role_arn}"}}]}}"#
    );
    let (caller_ak, _) = if namespace == "root" {
        mint_akia_key_root(authority, &format!("{role_name}-caller"), &caller_policy).await
    } else {
        mint_akia_key_in_ns(
            authority,
            namespace,
            &format!("{role_name}-caller"),
            &caller_policy,
        )
        .await
    };
    let caller_session = authority
        .signing_session(&caller_ak)
        .await
        .unwrap()
        .unwrap();
    let assumed = authority
        .assume_role_with_session(
            &caller_ak,
            &caller_session,
            AssumeRoleRequest {
                role_arn: &role_arn,
                role_session_name: session_name,
                duration_seconds: Some(900),
                policy_json: None,
                external_id: None,
                tags: &[],
                transitive_tag_keys: &[],
                source_identity: None,
            },
        )
        .await
        .unwrap();
    (
        assumed.credentials.access_key_id,
        assumed
            .credentials
            .secret_access_key
            .expose_secret()
            .to_owned(),
        assumed.credentials.session_token,
    )
}

pub async fn mint_sts_creds_in_ns(
    authority: &Authority,
    namespace: &str,
    role_name: &str,
    policy_json: &str,
    session_name: &str,
) -> Credentials {
    let (ak, sk, tok) =
        mint_asia_sts_creds_in_ns(authority, namespace, role_name, policy_json, session_name).await;
    Credentials {
        access_key_id: ak,
        secret_access_key: sk.into(),
        session_token: Some(tok.into()),
        expires_at: None,
    }
}

pub fn create_oidc_role_in_ns(
    authority: &Authority,
    namespace: &str,
    role_name: &str,
    expected_sub: &str,
    policy_json: &str,
) -> String {
    ensure_namespace(authority, namespace);
    let trust = format!(
        r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity","Condition":{{"StringEquals":{{"gamja:sub":["{expected_sub}"]}}}}}}]}}"#
    );
    authority
        .authz_store()
        .upsert_role(
            &ActorAuthority::root(),
            UpsertRoleInput {
                namespace: namespace.into(),
                name: role_name.into(),
                description: None,
                trust_policy_json: trust,
                attached_policies: vec![],
                inline_policy_json: Some(policy_json.into()),
                permission_boundary: None,
                max_session_secs: 3600,
                allow_console_admin: false,
                enabled: true,
            },
        )
        .unwrap();
    authority.authorizer().invalidate_cache();
    format!("arn:gamja:iam::{namespace}:role/{role_name}")
}

#[allow(clippy::too_many_arguments)]
pub fn presign_connect_token(
    scheme_prefix: &str,
    host_port: &str,
    region: &str,
    service: &str,
    user_param: &str,
    user: &str,
    access_key: &str,
    secret_key: &str,
    session_token: Option<&str>,
    epoch_secs: u64,
    expires_secs: u64,
) -> String {
    let amz_date = format_amz_date(epoch_secs);
    let short_date = &amz_date[..8];
    let scope = format!("{short_date}/{region}/{service}/aws4_request");
    let cred = format!("{access_key}/{scope}");
    let exp = expires_secs.to_string();
    let mut pairs = vec![
        (uri_encode(b"Action"), uri_encode(b"connect")),
        (
            uri_encode(user_param.as_bytes()),
            uri_encode(user.as_bytes()),
        ),
        (
            uri_encode(b"X-Amz-Algorithm"),
            uri_encode(SIGV4_ALGORITHM.as_bytes()),
        ),
        (uri_encode(b"X-Amz-Credential"), uri_encode(cred.as_bytes())),
        (uri_encode(b"X-Amz-Date"), uri_encode(amz_date.as_bytes())),
        (uri_encode(b"X-Amz-Expires"), uri_encode(exp.as_bytes())),
        (uri_encode(b"X-Amz-SignedHeaders"), uri_encode(b"host")),
    ];
    if let Some(tok) = session_token {
        pairs.push((
            uri_encode(b"X-Amz-Security-Token"),
            uri_encode(tok.as_bytes()),
        ));
    }
    pairs.sort();
    let canonical_qs = pairs
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");
    let canonical_req = format!("GET\n/\n{canonical_qs}\nhost:{host_port}\n\nhost\n{EMPTY_SHA256}");
    let sts = format!(
        "{SIGV4_ALGORITHM}\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical_req.as_bytes())
    );
    let k_signing = derive_signing_key(secret_key, short_date, region, service);
    let sig = model::hex::encode(&model::crypto::hmac_sha256(&*k_signing, sts.as_bytes()));
    format!("{scheme_prefix}{host_port}/?{canonical_qs}&X-Amz-Signature={sig}")
}

pub async fn bind_public_lease(
    authority: &Authority,
    creds: &Credentials,
    region: &str,
    target: &StackTarget,
    lease: &Lease,
) -> model::Result<Lease> {
    let session = authority
        .signing_session(&creds.access_key_id)
        .await?
        .expect("signing session");
    let principal = session.authz_principal().expect("authz principal");
    let mut public_lease = lease.clone();
    public_lease.token = publication::Publication {
        session: publication::SigningSession::verified(&creds.access_key_id)?,
        account: principal.namespace(),
        arn: principal.arn(),
        userid: principal.userid(),
        region,
        target,
        destroy: false,
    }
    .issue(lease, &lease.token)?;
    Ok(public_lease)
}

#[allow(clippy::too_many_arguments)]
pub fn signed_stack_http_request(
    method: http::Method,
    addr: SocketAddr,
    path: &str,
    region: &str,
    origin: Option<&str>,
    stack_header: &str,
    body: bytes::Bytes,
    creds: &Credentials,
) -> model::Result<HttpRequest> {
    let host = addr.to_string();
    let mut signed = http::Request::builder()
        .method(method.clone())
        .uri(path)
        .header("host", &host)
        .header(STACK_MUTATION, stack_header);
    if let Some(origin) = origin {
        signed = signed.header("origin", origin);
    }
    let mut signed = signed.body(body.clone()).unwrap();
    sign_request(&mut signed, creds, region, "iam", now_secs())?;

    let url = format!("https://{addr}{path}");
    let mut req = match method {
        http::Method::GET => HttpRequest::get(url),
        http::Method::POST => HttpRequest::post(url),
        other => panic!("unsupported method {other}"),
    };
    for (name, value) in signed.headers() {
        let key = name.as_str();
        if key.eq_ignore_ascii_case("host") {
            continue;
        }
        req = req
            .header(key, value.to_str().unwrap())
            .map_err(Error::backend)?;
    }
    req = req
        .header("x-forwarded-proto", "https")
        .map_err(Error::backend)?;
    if !body.is_empty() {
        req = req
            .header("content-type", "application/json")
            .map_err(Error::backend)?
            .body(body.to_vec());
    }
    Ok(req)
}

pub fn xml_child_text(root: &xmltree::Element, path: &[&str]) -> String {
    let mut cur = root;
    for tag in path {
        cur = cur
            .get_child(*tag)
            .unwrap_or_else(|| panic!("missing XML element <{tag}>"));
    }
    cur.get_text().expect("XML element text").into_owned()
}

pub fn parse_sts_xml_credentials(body: &[u8]) -> Credentials {
    let xml = xmltree::Element::parse(body).expect("parse STS XML");
    let creds = xml
        .get_child("AssumeRoleWithWebIdentityResult")
        .and_then(|r| r.get_child("Credentials"))
        .expect("STS Credentials element");
    Credentials {
        access_key_id: xml_child_text(creds, &["AccessKeyId"]),
        secret_access_key: xml_child_text(creds, &["SecretAccessKey"]).into(),
        session_token: Some(xml_child_text(creds, &["SessionToken"]).into()),
        expires_at: None,
    }
}
