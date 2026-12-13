//! Shared loopback OIDC login and role fixture for Console integration tests.
use auth::{
    Authority, Config, OidcConfig,
    authz::{ActorAuthority, UpsertNamespaceInput, UpsertRoleInput},
    oidc::JwtAlgorithm,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::Bytes;
use ed25519_dalek::{SigningKey, pkcs8::EncodePrivateKey};
use http::{Request, Response};
use http_body_util::{BodyExt, Full};
use hyper::{body::Incoming, service::service_fn};
use hyper_util::rt::TokioIo;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use parking_lot::Mutex;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, sync::Arc};
pub(crate) const ORIGIN: &str = "http://127.0.0.1:33334";

pub(crate) struct MockIdp {
    pub(super) issuer: String,
    flow: Arc<Mutex<Option<(String, String)>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for MockIdp {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl MockIdp {
    #[allow(clippy::disallowed_methods)]
    pub(crate) async fn start(sub: &str, groups: &[&str], aud: &str) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer = format!("http://{}", listener.local_addr().unwrap());
        let key = SigningKey::from_bytes(&[29u8; 32]);
        let jwk = json!({
            "kty": "OKP", "crv": "Ed25519", "kid": "move-key", "alg": "EdDSA", "use": "sig",
            "x": URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes()),
        });
        let disc = json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{issuer}/authorize"),
            "token_endpoint": format!("{issuer}/token"),
            "jwks_uri": format!("{issuer}/jwks"),
            "code_challenge_methods_supported": ["S256"],
        })
        .to_string();
        let jwks = json!({ "keys": [jwk] }).to_string();
        let flow: Arc<Mutex<Option<(String, String)>>> = Arc::new(Mutex::new(None));
        let (iss_c, sub_s, aud_s, flow_c) =
            (issuer.clone(), sub.to_owned(), aud.to_owned(), flow.clone());
        let grps: Vec<String> = groups.iter().map(|s| (*s).into()).collect();
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (disc, jwks, iss, sub, aud, grps, flow, key) = (
                    disc.clone(),
                    jwks.clone(),
                    iss_c.clone(),
                    sub_s.clone(),
                    aud_s.clone(),
                    grps.clone(),
                    flow_c.clone(),
                    key.clone(),
                );
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let (disc, jwks, iss, sub, aud, grps, flow, key) = (
                            disc.clone(),
                            jwks.clone(),
                            iss.clone(),
                            sub.clone(),
                            aud.clone(),
                            grps.clone(),
                            flow.clone(),
                            key.clone(),
                        );
                        async move {
                            let (code, body) = match req.uri().path() {
                                "/.well-known/openid-configuration" => (200, disc),
                                "/jwks" => (200, jwks),
                                "/token" => {
                                    let bytes = req.into_body().collect().await.unwrap().to_bytes();
                                    let f = model::encoding::parse_urlencoded_map(&bytes, 32);
                                    let (nonce, ch) = flow.lock().take().unwrap();
                                    assert_eq!(
                                        URL_SAFE_NO_PAD
                                            .encode(Sha256::digest(f["code_verifier"].as_bytes())),
                                        ch
                                    );
                                    let now = model::time::now_secs();
                                    let claims = json!({
                                        "iss": iss, "sub": sub, "aud": aud,
                                        "iat": now - 1, "exp": now + 600,
                                        "groups": grps, "nonce": nonce,
                                    });
                                    let mut h = Header::new(Algorithm::EdDSA);
                                    h.kid = Some("move-key".into());
                                    let tok = jsonwebtoken::encode(
                                        &h,
                                        &claims,
                                        &EncodingKey::from_ed_der(
                                            key.to_pkcs8_der().unwrap().as_bytes(),
                                        ),
                                    )
                                    .unwrap();
                                    (200, json!({ "id_token": tok }).to_string())
                                }
                                _ => (404, "{}".into()),
                            };
                            Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(code)
                                    .header("content-type", "application/json")
                                    .body(Full::new(Bytes::from(body)))
                                    .unwrap(),
                            )
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });
        Self { issuer, flow, task }
    }

    pub(crate) fn config(&self, aud: &str) -> Config {
        let mut cfg = Config::new(ORIGIN).unwrap();
        cfg.network.allow_insecure_loopback = true;
        let mut oidc = OidcConfig::new(&self.issuer, aud);
        oidc.allowed_algorithms = vec![JwtAlgorithm::EdDSA];
        cfg.providers.oidc = Some(oidc);
        cfg
    }

    pub(crate) async fn login(&self, auth: &Authority) -> auth::ConsoleSession {
        let l = auth.oidc_start().await.unwrap();
        let f: BTreeMap<String, String> = url::Url::parse(&l.authorization_url)
            .unwrap()
            .query_pairs()
            .into_owned()
            .collect();
        *self.flow.lock() = Some((f["nonce"].clone(), f["code_challenge"].clone()));
        auth.oidc_callback(&f["state"], "code", &l.pending_cookie)
            .await
            .unwrap()
    }
}

pub(crate) fn oidc_trust(issuer: &str, group: &str) -> String {
    json!({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRoleWithWebIdentity",
            "Condition": { "StringEquals": { "gamja:issuer": issuer, "gamja:claim/groups": [group] } }
        }]
    })
    .to_string()
}

pub(crate) fn upsert_role(
    auth: &Authority,
    name: &str,
    trust_json: &str,
    policy_json: &str,
) -> String {
    let actor = ActorAuthority::root();
    if auth.authz_store().get_namespace("root").unwrap().is_none() {
        auth.authz_store()
            .upsert_namespace(
                &actor,
                UpsertNamespaceInput {
                    namespace: "root".into(),
                    display_name: None,
                    description: None,
                    boundary_policy_json: None,
                },
            )
            .unwrap();
    }
    auth.authz_store()
        .upsert_role(
            &actor,
            UpsertRoleInput {
                namespace: "root".into(),
                name: name.into(),
                description: None,
                trust_policy_json: trust_json.into(),
                attached_policies: Vec::new(),
                inline_policy_json: Some(policy_json.into()),
                permission_boundary: None,
                max_session_secs: 3600,
                allow_console_admin: false,
                enabled: true,
            },
        )
        .unwrap();
    format!("arn:gamja:iam::root:role/{name}")
}
