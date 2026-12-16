//! Shared loopback OIDC identity provider fixture for workspace tests.
//!
//! Gated behind `#[cfg(any(test, feature = "test-support"))]` so default production
//! builds exclude it completely. Supports deterministic clocks, isolated ephemeral
//! loopback ports, explicit async shutdown (plus `Drop` cleanup), EdDSA/RS256/ECDSA
//! signing, dynamic JWKS rotation, PKCE/nonce interactive flows, and fault injection.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::missing_panics_doc,
    clippy::disallowed_methods
)]

use crate::{Authority, ConsoleSession, OidcConfig, oidc::JwtAlgorithm};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use bytes::Bytes;
use contracts::ops::WorkloadOidcIssuerConfig;
use ed25519_dalek::{Signer as _, SigningKey};
use http::Response;
use http_body_util::{BodyExt, Full};
use hyper::{Request, body::Incoming, service::service_fn};
use hyper_util::rt::TokioIo;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use model::{
    Result,
    time::{Clock, SystemClock},
};
use parking_lot::Mutex;
use ring::{
    rand::SystemRandom,
    signature::{
        ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair,
        KeyPair as _,
    },
};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    net::TcpListener,
    sync::{Notify, watch},
    task::{JoinHandle, JoinSet},
};

/// Test-only RSA-2048 modulus (base64url) for RS256 OIDC fixture tests.
const RS256_N_B64: &str = "5dGfys0FVMZmGp3ZYqd36UeDhG6hosmF0Yokpi7hSj-PkEj1xNNgOarLpXlAcQCY8BI9j1jmlts0ulU64q9uxwQgSe5pyGpETPuKkFa-bR6K1MGjh0Ev5ycbX2HsHDdSCZa2ev1NODk3AivKU1991NBiYBckxNmnC4R8qxB3aB3qXU3r3uic9zCNMEz9SSikkaJjPEZxYe2zS-NKeQnz_4-Vc9h4PCtBsVBD6yEx5EPUFDyKT9YDOcmFp8cxrxlfkfShN_hJfUoTe6Xoqdxd8ydW1ZC0pXSOzXuiozvig1iozqI6DS06TjIdE3I70fRfGKdZIu5Iqqc41SatwKkRsw";
/// Test-only RSA-2048 public exponent (base64url) for RS256 OIDC fixture tests.
const RS256_E_B64: &str = "AQAB";
/// Test-only RSA-2048 PKCS#1 DER (standard base64, no PEM header) matching [`RS256_N_B64`].
const RS256_PKCS1_DER_B64: &str = "MIIEowIBAAKCAQEA5dGfys0FVMZmGp3ZYqd36UeDhG6hosmF0Yokpi7hSj+PkEj1xNNgOarLpXlAcQCY8BI9j1jmlts0ulU64q9uxwQgSe5pyGpETPuKkFa+bR6K1MGjh0Ev5ycbX2HsHDdSCZa2ev1NODk3AivKU1991NBiYBckxNmnC4R8qxB3aB3qXU3r3uic9zCNMEz9SSikkaJjPEZxYe2zS+NKeQnz/4+Vc9h4PCtBsVBD6yEx5EPUFDyKT9YDOcmFp8cxrxlfkfShN/hJfUoTe6Xoqdxd8ydW1ZC0pXSOzXuiozvig1iozqI6DS06TjIdE3I70fRfGKdZIu5Iqqc41SatwKkRswIDAQABAoIBAB77UoJhfz19fZhK/VpaX0T4mhdJXsr2Re8Io4Yvvblnti/qVg+Ru2Aq0UdegDx7qyJ6IwhnILbnmEUiZkzW/6UevkeZN3OIN+r04ioxN3y4aFjkPepm9FFCKWODbPQk1Q9r3O/ZpAZXWD4Xry/sKKd+7DQuCovrF6Tq2G+rSZ2kYWBxMSdh0TpuQ2y/pJTda2cqd7Q81/GhEHpCIUpuhp/L5w7CB7jZ8AHwgadM/by3mMrVIJStQkZTB+Y0r2ZT2hJ08FgTrfk1+0UAMefurOkNaK+FLrG9QNrRhiDJ4PiSXIrQDTK7jcPMOYlPv5BiQbQuBMsSe9vRklNMdZwRe1ECgYEA+DGkJQGGIi4LWWpcYkGCi5O2KorMbvdOEZpRaiWRrn5vnDobdM+RcxbHF7xV6lwceyPzNZEA/Aa9HH3/5UQDRHvBLrTu6UoaIY4H9oO+cpHT8vZhVNUg8ed/7eJwh2XCdb7AuZemeiLq00CFq4N0/lppm4vNxVBXQbQUZpca1+sCgYEA7QwIxU/7+Zriy1DKDvJhck6Q1gK8ywfCI3defIvrcrnfelnXQF0M/Ul52zOObe7c3X1md/TgW+hITAkp+NokjZbwhPCfNR3Gi+8yelSxYZRt9+kZOwvB2RuTxZueTkQsNANgCcfwuq62XxOW6k0cp7/1cnQsoH5YeuKilFaUw1kCgYAMQUc9nImm/mcJDztojpuHkM+Z4iieAhAUxm3ms9wxpYSVTjk011rzN9i0z1PespWlbuz/ZB2MVDjaQ05zX5xZsVKkn8J8OnB33698+Jxaw+CXSpsbuTpbN3cVo+yygs/LSJPzlg1eUoMN003GXkNUm9pDF/AdIg5s7BtlxWhJ6QKBgQCxMHmt4+fZ4Gj+yVkAazVkGE4zasBsk1QO5r9+IajRjRb7ggRgXC3FdxLbQ2KH0jDOb1oU+LpseOjxzTfOiGEiZV1MQgD/103+c8Irpvsgka7RzS/K7zLrcq223Ggs4NCZ4Jv9M7NCGC7CSwZYBWQSEG8MKsLhBRBmatpUP5PboQKBgHh35j8FLV58805stQZh/ise+khoC+Qb19GOvfTd3yp8x+2l0oWM+Qc+Ies3SIrx4YzcR+DhzerA7ARhfnlNHMP+UINHGCWA3UJbvkmwZgH2vK4TIof/LfqLPo6GZsM1eBr+zzmupJejIBSNUPh9gREpndPO0sU599w6pNrqF89s";

/// Deterministic Ed25519 keypair + matching JWK for OIDC tests.
pub fn ed25519_keypair(seed: u8, kid: &str) -> (SigningKey, Value) {
    let key = SigningKey::from_bytes(&[seed; 32]);
    let jwk = json!({
        "kty": "OKP",
        "crv": "Ed25519",
        "kid": kid,
        "alg": "EdDSA",
        "use": "sig",
        "x": URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes()),
    });
    (key, jwk)
}

/// Sign arbitrary JSON claims with an Ed25519 key (no PKCS#8 feature required).
pub fn sign_eddsa(key: &SigningKey, kid: &str, claims: &Value) -> String {
    let header = json!({ "alg": "EdDSA", "typ": "JWT", "kid": kid });
    let input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header.to_string().as_bytes()),
        URL_SAFE_NO_PAD.encode(claims.to_string().as_bytes()),
    );
    let sig = key.sign(input.as_bytes());
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()))
}

/// Generate an ECDSA (P-256 or P-384) PKCS#8 keypair + matching JWK for OIDC tests.
pub fn ec_keypair(p384: bool, kid: &str) -> (Vec<u8>, Value) {
    let rng = SystemRandom::new();
    let (alg, crv, jalg, n) = if p384 {
        (&ECDSA_P384_SHA384_FIXED_SIGNING, "P-384", "ES384", 48)
    } else {
        (&ECDSA_P256_SHA256_FIXED_SIGNING, "P-256", "ES256", 32)
    };
    let p8 = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
    let p = EcdsaKeyPair::from_pkcs8(alg, p8.as_ref(), &rng)
        .unwrap()
        .public_key()
        .as_ref()
        .to_vec();
    (
        p8.as_ref().to_vec(),
        json!({
            "kty": "EC",
            "crv": crv,
            "kid": kid,
            "alg": jalg,
            "use": "sig",
            "x": URL_SAFE_NO_PAD.encode(&p[1..1 + n]),
            "y": URL_SAFE_NO_PAD.encode(&p[1 + n..1 + 2 * n]),
        }),
    )
}

/// Sign arbitrary JSON claims with an ECDSA PKCS#8 DER key (`ES256` or `ES384`).
pub fn sign_ec(p384: bool, der: &[u8], kid: &str, claims: &Value) -> String {
    let mut h = Header::new(if p384 {
        Algorithm::ES384
    } else {
        Algorithm::ES256
    });
    h.kid = Some(kid.into());
    jsonwebtoken::encode(&h, claims, &EncodingKey::from_ec_der(der)).unwrap()
}

/// Sign arbitrary JSON claims with the deterministic RS256 test key.
pub fn sign_rs256(kid: &str, claims: &Value) -> String {
    static KEY: std::sync::OnceLock<EncodingKey> = std::sync::OnceLock::new();
    let key = KEY.get_or_init(|| {
        let der = STANDARD.decode(RS256_PKCS1_DER_B64).unwrap();
        EncodingKey::from_rsa_der(&der)
    });
    let mut h = Header::new(Algorithm::RS256);
    h.kid = Some(kid.into());
    jsonwebtoken::encode(&h, claims, key).unwrap()
}

/// Signing key material backing a [`MockOidcIdp`].
#[derive(Clone)]
pub enum OidcSigningKey {
    Ed25519 { key: Box<SigningKey>, kid: String },
    Rs256 { kid: String },
}

impl OidcSigningKey {
    pub fn ed25519(seed: [u8; 32], kid: impl Into<String>) -> Self {
        Self::Ed25519 {
            key: Box::new(SigningKey::from_bytes(&seed)),
            kid: kid.into(),
        }
    }

    pub fn rs256(kid: impl Into<String>) -> Self {
        Self::Rs256 { kid: kid.into() }
    }

    pub fn kid(&self) -> &str {
        match self {
            Self::Ed25519 { kid, .. } | Self::Rs256 { kid } => kid,
        }
    }

    pub fn algorithm(&self) -> JwtAlgorithm {
        match self {
            Self::Ed25519 { .. } => JwtAlgorithm::EdDSA,
            Self::Rs256 { .. } => JwtAlgorithm::RS256,
        }
    }

    pub fn algorithm_name(&self) -> &'static str {
        match self {
            Self::Ed25519 { .. } => "EdDSA",
            Self::Rs256 { .. } => "RS256",
        }
    }

    pub fn jwk(&self) -> Value {
        match self {
            Self::Ed25519 { key, kid } => json!({
                "kty": "OKP",
                "crv": "Ed25519",
                "kid": kid,
                "alg": "EdDSA",
                "use": "sig",
                "x": URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes()),
            }),
            Self::Rs256 { kid } => json!({
                "kty": "RSA",
                "kid": kid,
                "alg": "RS256",
                "use": "sig",
                "n": RS256_N_B64,
                "e": RS256_E_B64,
            }),
        }
    }

    pub fn sign_with_kid(&self, kid: &str, claims: &Value) -> String {
        match self {
            Self::Ed25519 { key, .. } => sign_eddsa(key, kid, claims),
            Self::Rs256 { .. } => sign_rs256(kid, claims),
        }
    }

    pub fn sign(&self, claims: &Value) -> String {
        self.sign_with_kid(self.kid(), claims)
    }
}

/// Shared mutable state for a running [`MockOidcIdp`].
struct IdpState {
    issuer: String,
    key: Mutex<OidcSigningKey>,
    jwks: Mutex<Value>,
    disc: Mutex<Value>,
    discovery_hits: AtomicUsize,
    jwks_hits: AtomicUsize,
    fail_next: AtomicUsize,
    jwks_delay_ms: AtomicUsize,
    jwks_delay_started: Notify,
    flow: Mutex<Option<(String, String)>>,
    clock: Arc<dyn Clock>,
    sub: String,
    aud: String,
    groups: Vec<String>,
    extra_claims: Map<String, Value>,
}

type DiscoveryBuilder = Box<dyn FnOnce(&str) -> Value + Send>;

/// Builder for configuring a [`MockOidcIdp`].
pub struct MockOidcIdpBuilder {
    key: OidcSigningKey,
    clock: Arc<dyn Clock>,
    sub: String,
    aud: String,
    groups: Vec<String>,
    extra_claims: Map<String, Value>,
    jwks_path: String,
    discovery: Option<DiscoveryBuilder>,
    jwks: Option<Value>,
}

impl Default for MockOidcIdpBuilder {
    fn default() -> Self {
        Self {
            key: OidcSigningKey::ed25519([7u8; 32], "k1"),
            clock: Arc::new(SystemClock),
            sub: "person-stable".into(),
            aud: "console".into(),
            groups: vec!["operators".into()],
            extra_claims: Map::new(),
            jwks_path: "/jwks".into(),
            discovery: None,
            jwks: None,
        }
    }
}

impl MockOidcIdpBuilder {
    pub fn ed25519(mut self, seed: [u8; 32], kid: impl Into<String>) -> Self {
        self.key = OidcSigningKey::ed25519(seed, kid);
        self
    }

    pub fn rs256(mut self, kid: impl Into<String>) -> Self {
        self.key = OidcSigningKey::rs256(kid);
        self
    }

    pub fn clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    pub fn subject(mut self, sub: impl Into<String>) -> Self {
        self.sub = sub.into();
        self
    }

    pub fn audience(mut self, aud: impl Into<String>) -> Self {
        self.aud = aud.into();
        self
    }

    pub fn groups(mut self, groups: &[&str]) -> Self {
        self.groups = groups.iter().map(|s| (*s).to_owned()).collect();
        self
    }

    pub fn extra_claim(mut self, key: impl Into<String>, value: Value) -> Self {
        self.extra_claims.insert(key.into(), value);
        self
    }

    pub fn jwks_path(mut self, path: impl Into<String>) -> Self {
        self.jwks_path = path.into();
        self
    }

    pub fn discovery(mut self, f: impl FnOnce(&str) -> Value + Send + 'static) -> Self {
        self.discovery = Some(Box::new(f));
        self
    }

    pub fn jwks(mut self, jwks: Value) -> Self {
        self.jwks = Some(jwks);
        self
    }

    pub async fn start(self) -> MockOidcIdp {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer = format!("http://{}", listener.local_addr().unwrap());
        let jwks_path = self.jwks_path;
        let disc = self.discovery.map_or_else(
            || {
                json!({
                    "issuer": issuer,
                    "authorization_endpoint": format!("{issuer}/authorize"),
                    "token_endpoint": format!("{issuer}/token"),
                    "jwks_uri": format!("{issuer}{jwks_path}"),
                    "code_challenge_methods_supported": ["S256"],
                })
            },
            |f| f(&issuer),
        );
        let jwks = self
            .jwks
            .unwrap_or_else(|| json!({ "keys": [self.key.jwk()] }));
        let state = Arc::new(IdpState {
            issuer: issuer.clone(),
            key: Mutex::new(self.key),
            jwks: Mutex::new(jwks),
            disc: Mutex::new(disc),
            discovery_hits: AtomicUsize::new(0),
            jwks_hits: AtomicUsize::new(0),
            fail_next: AtomicUsize::new(0),
            jwks_delay_ms: AtomicUsize::new(0),
            jwks_delay_started: Notify::new(),
            flow: Mutex::new(None),
            clock: self.clock,
            sub: self.sub,
            aud: self.aud,
            groups: self.groups,
            extra_claims: self.extra_claims,
        });
        let (stop, mut stopping) = watch::channel(false);
        let st = Arc::clone(&state);
        let task = tokio::spawn(async move {
            let mut connections = JoinSet::new();
            loop {
                let stream = tokio::select! {
                    biased;
                    changed = stopping.changed() => {
                        if changed.is_err() || *stopping.borrow() {
                            break;
                        }
                        continue;
                    }
                    Some(_) = connections.join_next(), if !connections.is_empty() => continue,
                    accepted = listener.accept() => match accepted {
                        Ok((stream, _)) => stream,
                        Err(_) => break,
                    },
                };
                let s = Arc::clone(&st);
                connections.spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let s = Arc::clone(&s);
                        async move {
                            Ok::<_, std::convert::Infallible>(handle_request(&s, req).await)
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .keep_alive(false)
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
            connections.abort_all();
            while connections.join_next().await.is_some() {}
        });
        MockOidcIdp {
            issuer,
            state,
            stop,
            task: Some(task),
        }
    }
}

async fn handle_request(s: &IdpState, req: Request<Incoming>) -> Response<Full<Bytes>> {
    if s.fail_next
        .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
        .is_ok()
    {
        return Response::builder()
            .status(503)
            .header("content-type", "text/plain")
            .body(Full::new(Bytes::from_static(b"outage")))
            .unwrap();
    }
    let path = req.uri().path().to_owned();
    let query = req.uri().query().unwrap_or("").to_owned();
    match path.as_str() {
        "/.well-known/openid-configuration" => {
            s.discovery_hits.fetch_add(1, Ordering::SeqCst);
            json_resp(200, s.disc.lock().to_string())
        }
        "/jwks" | "/openid/v1/jwks" | "/custom-jwks" => {
            s.jwks_hits.fetch_add(1, Ordering::SeqCst);
            let d = s.jwks_delay_ms.load(Ordering::SeqCst);
            if d > 0 {
                s.jwks_delay_started.notify_one();
                tokio::time::sleep(Duration::from_millis(d as u64)).await;
            }
            json_resp(200, s.jwks.lock().to_string())
        }
        "/authorize" => {
            let params: BTreeMap<String, String> = url::form_urlencoded::parse(query.as_bytes())
                .into_owned()
                .collect();
            let nonce = params.get("nonce").cloned().unwrap_or_default();
            let challenge = params.get("code_challenge").cloned().unwrap_or_default();
            *s.flow.lock() = Some((nonce, challenge));
            let state_param: String = url::form_urlencoded::byte_serialize(
                params.get("state").map_or("", String::as_str).as_bytes(),
            )
            .collect();
            let redirect_uri = params.get("redirect_uri").map_or("", String::as_str);
            Response::builder()
                .status(302)
                .header(
                    "location",
                    format!("{redirect_uri}?code=mock-auth-code&state={state_param}"),
                )
                .body(Full::new(Bytes::new()))
                .unwrap()
        }
        "/token" => {
            let bytes = req.into_body().collect().await.unwrap().to_bytes();
            let form: BTreeMap<String, String> =
                url::form_urlencoded::parse(&bytes).into_owned().collect();
            let (nonce, challenge) = s.flow.lock().take().unwrap_or_default();
            if !challenge.is_empty() {
                assert_eq!(
                    URL_SAFE_NO_PAD.encode(Sha256::digest(form["code_verifier"].as_bytes())),
                    challenge
                );
            }
            let now = s.clock.now_secs();
            let mut obj = Map::new();
            obj.insert("iss".into(), Value::String(s.issuer.clone()));
            obj.insert("sub".into(), Value::String(s.sub.clone()));
            obj.insert("aud".into(), Value::String(s.aud.clone()));
            obj.insert("iat".into(), json!(now.saturating_sub(1)));
            obj.insert("exp".into(), json!(now + 600));
            obj.insert("nonce".into(), Value::String(nonce));
            if !s.groups.is_empty() {
                obj.insert("groups".into(), json!(s.groups));
            }
            for (k, v) in &s.extra_claims {
                obj.insert(k.clone(), v.clone());
            }
            let claims = Value::Object(obj);
            let id_token = s.key.lock().sign(&claims);
            json_resp(200, json!({ "id_token": id_token }).to_string())
        }
        _ => json_resp(404, "{}".into()),
    }
}

fn json_resp(status: u16, body: String) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .header("connection", "close")
        .body(Full::new(Bytes::from(body)))
        .unwrap()
}

/// Canonical loopback OIDC fixture server for workspace tests.
pub struct MockOidcIdp {
    pub issuer: String,
    state: Arc<IdpState>,
    stop: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
}

impl Drop for MockOidcIdp {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

impl MockOidcIdp {
    pub fn builder() -> MockOidcIdpBuilder {
        MockOidcIdpBuilder::default()
    }

    /// Start an EdDSA loopback OIDC IdP (`kid: "k1"`, `sub: "person-stable"`, `aud: "console"`).
    pub async fn start() -> Self {
        Self::builder().start().await
    }

    /// Explicitly stop the listener and await connection cleanup.
    pub async fn shutdown(mut self) {
        let _ = self.stop.send(true);
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }

    pub fn now_secs(&self) -> u64 {
        self.state.clock.now_secs()
    }

    /// Active signing key clone (useful for signing custom/negative test cases).
    pub fn signing_key(&self) -> OidcSigningKey {
        self.state.key.lock().clone()
    }

    /// Default valid claims for this IdP using its configured clock.
    pub fn default_claims(&self) -> Value {
        let now = self.now_secs();
        json!({
            "iss": self.issuer,
            "sub": self.state.sub,
            "aud": self.state.aud,
            "iat": now.saturating_sub(1),
            "exp": now + 600,
            "groups": self.state.groups,
        })
    }

    /// Sign arbitrary claims with the active signing key and its `kid`.
    pub fn sign_claims(&self, claims: &Value) -> String {
        self.state.key.lock().sign(claims)
    }

    /// Sign arbitrary claims with the active signing key under an explicit `kid`.
    pub fn sign_claims_with_kid(&self, kid: &str, claims: &Value) -> String {
        self.state.key.lock().sign_with_kid(kid, claims)
    }

    /// Sign a standard JWT for `(sub, groups)` against this IdP's configured audience.
    pub fn sign_jwt(&self, sub: &str, groups: &[&str]) -> String {
        self.sign_token_for(sub, &self.state.aud, groups)
    }

    /// Sign a token using [`Self::default_claims`].
    pub fn sign_token(&self) -> String {
        self.sign_claims(&self.default_claims())
    }

    /// Sign a token for explicit `(sub, aud, groups)` using this IdP's configured clock.
    pub fn sign_token_for(&self, sub: &str, aud: &str, groups: &[&str]) -> String {
        let now = self.now_secs();
        self.sign_claims(&json!({
            "iss": self.issuer,
            "sub": sub,
            "aud": aud,
            "iat": now.saturating_sub(1),
            "exp": now + 600,
            "groups": groups,
        }))
    }

    /// Build an [`OidcConfig`] for this IdP's configured audience and active signing algorithm.
    pub fn oidc_config(&self) -> OidcConfig {
        self.oidc_config_for(&self.state.aud)
    }

    /// Build an [`OidcConfig`] for an explicit `client_id` and this IdP's active signing algorithm.
    pub fn oidc_config_for(&self, client_id: &str) -> OidcConfig {
        let mut c = OidcConfig::new(&self.issuer, client_id);
        c.allowed_algorithms = vec![self.state.key.lock().algorithm()];
        c
    }

    /// Build a [`WorkloadOidcIssuerConfig`] trusting this IdP for `audiences`.
    pub fn workload_issuer_config(
        &self,
        name: &str,
        audiences: &[&str],
    ) -> WorkloadOidcIssuerConfig {
        WorkloadOidcIssuerConfig {
            operator_bindings: vec![],
            name: name.to_owned(),
            issuer_url: self.issuer.clone(),
            audiences: audiences.iter().map(|a| (*a).to_owned()).collect(),
            allowed_algorithms: vec![self.state.key.lock().algorithm_name().to_owned()],
            enabled: true,
            ..WorkloadOidcIssuerConfig::default()
        }
    }

    /// Record `(nonce, code_challenge)` for an upcoming direct `oidc_callback` call.
    pub fn prepare_flow(&self, nonce: impl Into<String>, code_challenge: impl Into<String>) {
        *self.state.flow.lock() = Some((nonce.into(), code_challenge.into()));
    }

    /// Execute an interactive OIDC PKCE + nonce login against `auth`.
    pub async fn login(&self, auth: &Authority) -> Result<ConsoleSession> {
        let start = auth.oidc_start().await?;
        let params: BTreeMap<String, String> = url::Url::parse(&start.authorization_url)
            .unwrap()
            .query_pairs()
            .into_owned()
            .collect();
        self.prepare_flow(
            params["nonce"].clone(),
            params.get("code_challenge").cloned().unwrap_or_default(),
        );
        auth.oidc_callback(&params["state"], "code", &start.pending_cookie)
            .await
    }

    pub fn discovery_hits(&self) -> usize {
        self.state.discovery_hits.load(Ordering::SeqCst)
    }

    pub fn jwks_hits(&self) -> usize {
        self.state.jwks_hits.load(Ordering::SeqCst)
    }

    pub fn jwks(&self) -> Value {
        self.state.jwks.lock().clone()
    }

    pub fn set_jwks(&self, jwks: Value) {
        *self.state.jwks.lock() = jwks;
    }

    /// Rotate the active signing key and publish the new key in JWKS (optionally retaining old keys).
    pub fn rotate_key(&self, new_key: OidcSigningKey, keep_previous: bool) {
        let new_jwk = new_key.jwk();
        *self.state.key.lock() = new_key;
        let mut jwks = self.state.jwks.lock();
        if keep_previous {
            let keys = jwks
                .as_object_mut()
                .and_then(|o| o.get_mut("keys"))
                .and_then(Value::as_array_mut);
            if let Some(arr) = keys {
                arr.push(new_jwk);
                return;
            }
        }
        *jwks = json!({ "keys": [new_jwk] });
    }

    /// Inject `count` consecutive HTTP 503 outage responses before resuming normal responses.
    pub fn fail_next(&self, count: usize) {
        self.state.fail_next.store(count, Ordering::SeqCst);
    }

    pub fn set_jwks_delay_ms(&self, ms: usize) {
        self.state.jwks_delay_ms.store(ms, Ordering::SeqCst);
    }

    pub fn jwks_delay_started(&self) -> &Notify {
        &self.state.jwks_delay_started
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{loopback_cfg, mem_tables};
    use std::sync::atomic::AtomicU64;

    struct FixedClock(AtomicU64);
    impl Clock for FixedClock {
        fn now_ms(&self) -> u64 {
            self.0.load(Ordering::Acquire)
        }
    }

    #[tokio::test]
    async fn fixture_deterministic_clock_rs256_rotation_outage_and_teardown() {
        let now_secs = SystemClock.now_secs();
        let clock = Arc::new(FixedClock(AtomicU64::new(now_secs * 1000)));
        let idp = MockOidcIdp::builder()
            .ed25519([31u8; 32], "k-old")
            .clock(clock.clone())
            .start()
            .await;

        let mut cfg = loopback_cfg();
        let mut oidc = idp.oidc_config();
        oidc.refresh_cooldown = Duration::from_millis(10);
        cfg.providers.oidc = Some(oidc);
        let auth = Authority::new(mem_tables(), cfg).await.unwrap();

        // 1. Valid EdDSA token verifies against the deterministic clock.
        let tok_old = idp.sign_token();
        assert_eq!(
            auth.verify_identity(&tok_old).await.unwrap().subject,
            "person-stable"
        );

        // 2. Winding the fixture clock into the past produces an expired token that is rejected.
        clock.0.store((now_secs - 1000) * 1000, Ordering::Release);
        let expired = idp.sign_token();
        assert!(auth.verify_identity(&expired).await.is_err());
        clock.0.store(now_secs * 1000, Ordering::Release);

        // 3. Key rotation publishes the new kid and rejects tokens signed with the retired kid.
        idp.rotate_key(OidcSigningKey::ed25519([32u8; 32], "k-new"), false);
        tokio::time::sleep(Duration::from_millis(25)).await;
        let tok_new = idp.sign_token();
        assert_eq!(
            auth.verify_identity(&tok_new).await.unwrap().subject,
            "person-stable"
        );
        assert!(auth.verify_identity(&tok_old).await.is_err());

        // 4. RS256 fixture verifies cleanly on an isolated port in parallel.
        let rs_idp = MockOidcIdp::builder()
            .rs256("rsa-test-1")
            .audience("console-client")
            .start()
            .await;
        let mut rs_cfg = loopback_cfg();
        rs_cfg.providers.oidc = Some(rs_idp.oidc_config());
        let rs_auth = Authority::new(mem_tables(), rs_cfg).await.unwrap();
        let rs_tok = rs_idp.sign_token();
        assert_eq!(
            rs_auth.verify_identity(&rs_tok).await.unwrap().subject,
            "person-stable"
        );

        // 5. Outage injection returns 503 until exhausted, then recovers cleanly.
        rs_idp.fail_next(1);
        let mut outage_cfg = loopback_cfg();
        let mut o = rs_idp.oidc_config();
        o.refresh_cooldown = Duration::from_millis(10);
        outage_cfg.providers.oidc = Some(o);
        let outage_auth = Authority::new(mem_tables(), outage_cfg).await.unwrap();
        assert!(outage_auth.verify_identity(&rs_tok).await.is_err());
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(outage_auth.verify_identity(&rs_tok).await.is_ok());

        // 6. Explicit async teardown shuts down both listeners cleanly.
        idp.shutdown().await;
        rs_idp.shutdown().await;
    }
}
