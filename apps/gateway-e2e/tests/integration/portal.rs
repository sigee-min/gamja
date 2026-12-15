use auth::{
    Authority, ConsoleSession,
    authz::{ActorAuthority, UpsertRoleInput},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::Bytes;
use ed25519_dalek::{SigningKey, pkcs8::EncodePrivateKey};
use http_body_util::Full;
use hyper::{Request, Response, body::Incoming, service::service_fn};
use hyper_util::rt::TokioIo;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use parking_lot::Mutex;
use serde_json::{Value, json};
use std::{collections::BTreeMap, net::SocketAddr, sync::Arc};
use tokio::{
    net::{TcpListener, TcpStream},
    task::JoinHandle,
};
use tokio_rustls::TlsConnector;

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
pub struct Server {
    pub url: String,
    task: JoinHandle<()>,
}
impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub struct Idp {
    pub server: Server,
    nonce: Arc<Mutex<String>>,
}
impl Idp {
    pub async fn start() -> Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}", listener.local_addr()?);
        let issuer = url.clone();
        let nonce = Arc::new(Mutex::new(String::new()));
        let pending = nonce.clone();
        let key = SigningKey::from_bytes(&[19; 32]);
        let public = URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes());
        let signing = EncodingKey::from_ed_der(key.to_pkcs8_der()?.as_bytes());
        let task = tokio::spawn(async move {
            loop {
                let (stream, _) = streaming::net::accept_resilient(&listener).await;
                let svc = service_fn(async |req: Request<Incoming>| {
                    let body = match req.uri().path() {
                        "/.well-known/openid-configuration" => {
                            json!({
                                "issuer":issuer,
                                "authorization_endpoint":format!("{issuer}/authorize"),
                                "token_endpoint":format!("{issuer}/token"),
                                "jwks_uri":format!("{issuer}/jwks"),
                                "code_challenge_methods_supported":["S256"]
                            })
                        }
                        "/jwks" => {
                            json!({"keys":[{"kty":"OKP","crv":"Ed25519","kid":"test-key","alg":"EdDSA","use":"sig","x":public}]})
                        }
                        "/token" => {
                            let now = model::time::now_secs();
                            let claims = json!({
                                "iss":issuer,"sub":"reader","aud":"console",
                                "iat":now-1,"exp":now+600,"groups":["readers"],
                                "nonce":pending.lock().clone()
                            });
                            let mut header = Header::new(Algorithm::EdDSA);
                            header.kid = Some("test-key".into());
                            json!({"id_token":jsonwebtoken::encode(&header,&claims,&signing).map_err(std::io::Error::other)?})
                        }
                        _ => return Err(std::io::Error::other("unexpected OIDC request")),
                    };
                    Response::builder()
                        .header("content-type", "application/json")
                        .header("connection", "close")
                        .body(Full::new(Bytes::from(body.to_string())))
                        .map_err(std::io::Error::other)
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            }
        });
        Ok(Self {
            server: Server { url, task },
            nonce,
        })
    }
    pub async fn login(&self, auth: &Authority) -> Result<ConsoleSession> {
        let login = auth.oidc_start().await?;
        let fields: BTreeMap<_, _> = url::Url::parse(&login.authorization_url)?
            .query_pairs()
            .into_owned()
            .collect();
        *self.nonce.lock() = fields["nonce"].clone();
        Ok(auth
            .oidc_callback(&fields["state"], "code", &login.pending_cookie)
            .await?)
    }
}

// Preserve the original Host and signed headers. Record only the operation paths.
pub async fn edge(
    cert: &[u8],
    key: &[u8],
    ca: &[u8],
    addr: SocketAddr,
    paths: Arc<Mutex<Vec<String>>>,
) -> Result<Server> {
    let material = pki::tls::ClusterPeerMaterial::from_pem(cert, key, ca)?;
    let mut cfg = (*material.client_config()?).clone();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = TlsConnector::from(Arc::new(cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}", listener.local_addr()?);
    let task = tokio::spawn(async move {
        loop {
            let (stream, _) = streaming::net::accept_resilient(&listener).await;
            let paths = paths.clone();
            let connector = connector.clone();
            tokio::spawn(async move {
                let svc = service_fn(async |req: Request<Incoming>| {
                    let mut req = req;
                    req.headers_mut()
                        .insert("x-forwarded-proto", http::HeaderValue::from_static("https"));
                    paths.lock().push(req.uri().path().into());
                    let tls = connector
                        .connect(
                            "localhost".try_into().map_err(std::io::Error::other)?,
                            TcpStream::connect(addr).await?,
                        )
                        .await?;
                    let (mut sender, conn) =
                        hyper::client::conn::http1::handshake(TokioIo::new(tls))
                            .await
                            .map_err(std::io::Error::other)?;
                    tokio::spawn(conn);
                    sender
                        .send_request(req)
                        .await
                        .map_err(std::io::Error::other)
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    Ok(Server { url, task })
}

pub fn set_role(auth: &Authority, idp: &Idp, statements: Vec<Value>) -> Result<()> {
    let trust = json!({
        "Version":"2012-10-17",
        "Statement":[{
            "Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity",
            "Condition":{"StringEquals":{"gamja:issuer":idp.server.url,"gamja:claim/groups":["readers"]}}
        }]
    });
    let policy = json!({"Version":"2012-10-17","Statement":statements});
    auth.authz_store().upsert_role(
        &ActorAuthority::root(),
        UpsertRoleInput {
            namespace: "root".into(),
            name: "portal".into(),
            description: None,
            trust_policy_json: trust.to_string(),
            inline_policy_json: Some(policy.to_string()),
            attached_policies: vec![],
            permission_boundary: None,
            max_session_secs: 3600,
            allow_console_admin: false,
            enabled: true,
        },
    )?;
    auth.authorizer().record_security_sync();
    Ok(())
}
