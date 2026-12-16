use auth::{
    Authority,
    authz::{ActorAuthority, UpsertRoleInput},
    test_support::MockOidcIdp,
};
use hyper::{Request, body::Incoming, service::service_fn};
use hyper_util::rt::TokioIo;
use parking_lot::Mutex;
use serde_json::{Value, json};
use std::{net::SocketAddr, sync::Arc};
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

pub async fn start_idp() -> MockOidcIdp {
    MockOidcIdp::builder()
        .ed25519([19; 32], "test-key")
        .subject("reader")
        .audience("console")
        .groups(&["readers"])
        .start()
        .await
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

pub fn set_role(auth: &Authority, idp: &MockOidcIdp, statements: Vec<Value>) -> Result<()> {
    let trust = json!({
        "Version":"2012-10-17",
        "Statement":[{
            "Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity",
            "Condition":{"StringEquals":{"gamja:issuer":idp.issuer,"gamja:claim/groups":["readers"]}}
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
