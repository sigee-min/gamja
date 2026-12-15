//! Real User Portal cookie requests through the Edge mTLS boundary to gw-rdb.
use crate::common;

use auth::{
    Authority, ConsoleSession,
    authz::{ActorAuthority, UpsertRoleInput},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::Bytes;
use common::{LiveRdbStack, mint_akia_key, send_rds_data_request};
use contracts::iam_actions::{rds_data as rds, secretsmanager};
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
use transport::http_client::{HttpClient, HttpRequest};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
const CLUSTER: &str = "arn:aws:rds:us-east-1:000000000000:cluster:default";
const SECRET: &str = "arn:aws:secretsmanager:us-east-1:000000000000:secret:app-db";

struct Server {
    url: String,
    task: JoinHandle<()>,
}
impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct Idp {
    server: Server,
    nonce: Arc<Mutex<String>>,
}
impl Idp {
    async fn start() -> Result<Self> {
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
    async fn login(&self, auth: &Authority) -> Result<ConsoleSession> {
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
async fn edge(
    stack: &LiveRdbStack,
    addr: SocketAddr,
    paths: Arc<Mutex<Vec<String>>>,
) -> Result<Server> {
    let material = pki::tls::ClusterPeerMaterial::from_pem(
        &stack.edge_cert_pem,
        &stack.edge_key_pem,
        &stack.ca_pem,
    )?;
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

struct Portal {
    client: HttpClient,
    edge: Server,
    session: ConsoleSession,
}
impl Portal {
    async fn post(&self, path: &str, mut body: Value, status: u16) -> Result<Value> {
        if path.starts_with("rdb/") {
            body["resource_arn"] = json!(CLUSTER);
            body["secret_arn"] = json!(SECRET);
            body["database"] = json!("postgres");
        }
        let req = HttpRequest::post(format!("{}/console/api/user/{path}", self.edge.url))
            .header("origin", "http://localhost:8080")?
            .header("cookie", &format!("gamja_session={}", self.session.cookie))?
            .header("x-csrf-token", &self.session.csrf_token)?
            .json(&body)?;
        let response = self.client.send(req).await?;
        if path == "sts/credentials" {
            assert_eq!(response.status.as_u16(), status);
            return Ok(Value::Null);
        }
        let value: Value = response
            .json()
            .map_err(|e| format!("{path}: {} {e}", response.status))?;
        assert_eq!(response.status.as_u16(), status, "{path}: {value}");
        if status == 403 {
            assert_eq!(value["code"], "AccessDenied");
            assert!(
                value["request_id"]
                    .as_str()
                    .is_some_and(|id| !id.is_empty())
            );
        }
        Ok(value)
    }
    async fn browse(&self) -> Result<()> {
        let db = self.post("rdb/containers", json!({}), 200).await?;
        assert!(
            db["containers"]
                .as_array()
                .ok_or("containers")?
                .iter()
                .any(|c| c["id"] == "postgres")
        );
        let tables = self.post("rdb/collections", json!({}), 200).await?;
        assert!(
            tables["collections"]
                .as_array()
                .ok_or("collections")?
                .iter()
                .any(|c| c["name"] == "portal_items")
        );
        let mut cursor = Value::Null;
        let mut id = 0;
        for _ in 0..5 {
            let page = self
                .post(
                    "rdb/page",
                    json!({"table":"portal_items","limit":200,"cursor":cursor}),
                    200,
                )
                .await?;
            for row in page["rows"].as_array().ok_or("rows")? {
                id += 1;
                assert_eq!(row[0]["value"], id.to_string());
            }
            cursor = page["next_cursor"].clone();
        }
        assert_eq!(id, 1000);
        assert!(cursor.is_null());
        Ok(())
    }
}

fn configure_role(auth: &Authority, idp: &Idp, actions: &[&str], secret: bool) -> Result<()> {
    let mut statements = vec![json!({"Effect":"Allow","Action":actions,"Resource":CLUSTER})];
    if actions.is_empty() {
        statements = vec![
            json!({"Effect":"Allow","Action":contracts::iam_actions::sts::ASSUME_ROLE,"Resource":"*"}),
        ];
    }
    if secret {
        statements.push(
            json!({"Effect":"Allow","Action":secretsmanager::GET_SECRET_VALUE,"Resource":SECRET}),
        );
    }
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

async fn seed(stack: &LiveRdbStack) {
    let policy = json!({"Version":"2012-10-17","Statement":[{
        "Effect":"Allow","Action":[rds::EXECUTE_STATEMENT,secretsmanager::GET_SECRET_VALUE],"Resource":"*"
    }]});
    let (ak, sk) = mint_akia_key(&stack.authority(), "portal-seed", &policy.to_string()).await;
    stack.sync_gw_authz();
    let values = (1..=1000)
        .map(|id| format!("({id})"))
        .collect::<Vec<_>>()
        .join(",");
    for sql in [
        "CREATE TABLE public.portal_items (id bigint PRIMARY KEY)",
        &format!("INSERT INTO public.portal_items VALUES {values}"),
    ] {
        let (status, _, body) = send_rds_data_request(
            stack,
            stack.gw.data_api_addr(),
            "/Execute",
            &json!({"resourceArn":CLUSTER,"secretArn":SECRET,"database":"postgres","sql":sql}),
            &ak,
            &sk,
            None,
        )
        .await;
        assert_eq!(status, 200, "seed: {body}");
    }
}

// The portal never exposes transaction IDs or credentials. Probe the same role
// directly with a separate transaction to verify the engine released its slot.
async fn check_denied_rollback(
    stack: &LiveRdbStack,
    auth: &Authority,
    session: &ConsoleSession,
) -> Result<()> {
    let creds = auth
        .issue_user_sts(auth::sts::IssueUserStsRequest {
            cookie: &session.cookie,
            csrf: &session.csrf_token,
            duration_seconds: 900,
            scope: auth::sts::UserStsScope::RdsData,
            role_session_name: None,
        })
        .await?
        .credentials;
    let call = async |path: &str, body: &Value| {
        send_rds_data_request(
            stack,
            stack.gw.data_api_addr(),
            path,
            body,
            &creds.access_key_id,
            creds.secret_access_key.expose_secret(),
            Some(&creds.session_token),
        )
        .await
    };
    let mut body = json!({"resourceArn":CLUSTER,"secretArn":SECRET,"database":"postgres"});
    let (status, _, tx) = call("/BeginTransaction", &body).await;
    assert_eq!(status, 200);
    body["transactionId"] = tx["transactionId"].clone();
    let (status, _, _) = call("/RollbackTransaction", &body).await;
    assert_eq!(status, 403);
    body["sql"] = json!("SELECT 1");
    let (status, _, result) = call("/Execute", &body).await;
    assert_eq!(status, 400);
    assert!(
        result["message"]
            .as_str()
            .is_some_and(|m| m.contains("is not active"))
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn portal_cookie_rdb_role_intersection() -> Result<()> {
    let stack = LiveRdbStack::start_with_shards(None, 4).await;
    seed(&stack).await;
    let paths = Arc::new(Mutex::new(Vec::new()));
    let data = edge(&stack, stack.gw.data_api_addr(), paths.clone()).await?;
    let idp = Idp::start().await?;
    let console = stack.start_console(&idp.server.url, data.url.clone()).await;
    let auth = console.authority().ok_or("console authority")?;
    let full = [
        rds::EXECUTE_STATEMENT,
        rds::BEGIN_TRANSACTION,
        rds::ROLLBACK_TRANSACTION,
    ];
    configure_role(auth, &idp, &[], false)?;
    stack.sync_gw_authz();
    let mut portal = Portal {
        client: HttpClient::new(Default::default())?,
        edge: edge(&stack, console.http_addr(), Default::default()).await?,
        session: idp.login(auth).await?,
    };
    portal
        .post(
            "sts/credentials",
            json!({"duration_secs":900,"scope":"rds-data"}),
            400,
        )
        .await?;
    configure_role(auth, &idp, &full, true)?;
    stack.sync_gw_authz();
    portal.session = idp.login(auth).await?;
    portal.browse().await?;
    let query = json!({"sql":"SELECT COUNT(*) FROM public.portal_items"});
    let count = portal.post("rdb/query", query.clone(), 200).await?;
    assert_eq!(count["rows"][0][0]["value"], "1000");
    let denied = portal
        .post(
            "rdb/query",
            json!({"sql":"DELETE FROM public.portal_items"}),
            400,
        )
        .await?;
    assert_eq!(denied["code"], "ReadOnlyTransaction");
    for (actions, secret) in [
        (&full[..1], true),
        (&full[1..], true),
        (&full[..], false),
        (&full[..2], true),
    ] {
        configure_role(auth, &idp, actions, secret)?;
        stack.sync_gw_authz();
        portal.session = idp.login(auth).await?;
        if actions.len() == 1 {
            portal.browse().await?;
        } else if !secret || !actions.contains(&rds::EXECUTE_STATEMENT) {
            portal.post("rdb/containers", json!({}), 403).await?;
        }
        paths.lock().clear();
        let denied = portal.post("rdb/query", query.clone(), 403).await?;
        if actions.len() == 1 {
            assert_eq!(*paths.lock(), ["/BeginTransaction"]);
        }
        if !actions.contains(&rds::ROLLBACK_TRANSACTION) && actions.len() == 2 {
            assert!(
                denied["error"]
                    .as_str()
                    .is_some_and(|e| e.contains("rollback failed"))
            );
            assert!(paths.lock().iter().any(|p| p == "/RollbackTransaction"));
            check_denied_rollback(&stack, auth, &portal.session).await?;
        }
    }
    drop(portal);
    console.shutdown().await?;
    stack.shutdown().await;
    Ok(())
}
