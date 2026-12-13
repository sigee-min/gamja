use super::*;
#[path = "tests_discovery.rs"]
mod discovery;
use crate::{console_http::ConsoleHttpHandler, shared::tests::test_tables};
use auth::{
    Authority, Config, OidcConfig,
    authz::{ActorAuthority, UpsertNamespaceInput, UpsertRoleInput},
    oidc::JwtAlgorithm,
    user::storage::{Directory, MoveOutcome, Node, Share, Storage},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::Bytes;
use contracts::authz::{AuthMethod, AuthenticatedPrincipalSpec, Principal, PrincipalKind};
use ed25519_dalek::{SigningKey, pkcs8::EncodePrivateKey};
use http::{Request, Response};
use http_body_util::{BodyExt, Full};
use hyper::{body::Incoming, service::service_fn};
use hyper_util::rt::TokioIo;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use model::{Error, Result};
use parking_lot::Mutex;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

const ORIGIN: &str = "http://127.0.0.1:33334";

struct StoredFile {
    bytes: Vec<u8>,
    version: String,
}

struct MemFileStorage {
    shares: Vec<String>,
    fail_shares: Mutex<Option<&'static str>>,
    files: Mutex<BTreeMap<(String, String), StoredFile>>,
    move_calls: AtomicUsize,
}

impl MemFileStorage {
    fn share_metadata(id: &str) -> Share {
        Share {
            id: id.into(),
            name: id.into(),
            host: "127.0.0.1".into(),
            port: 2049,
            read_only: false,
            export_path: format!("/{id}"),
        }
    }

    fn new(shares: &[&str]) -> Self {
        Self {
            shares: shares.iter().map(|s| (*s).to_owned()).collect(),
            fail_shares: Mutex::new(None),
            files: Mutex::new(BTreeMap::new()),
            move_calls: AtomicUsize::new(0),
        }
    }

    fn seed(&self, share: &str, path: &str, bytes: &[u8], version: &str) {
        self.files.lock().insert(
            (share.to_owned(), path.to_owned()),
            StoredFile {
                bytes: bytes.to_vec(),
                version: version.to_owned(),
            },
        );
    }

    fn get_bytes(&self, share: &str, path: &str) -> Option<Vec<u8>> {
        self.files
            .lock()
            .get(&(share.to_owned(), path.to_owned()))
            .map(|f| f.bytes.clone())
    }

    fn get_version(&self, share: &str, path: &str) -> Option<String> {
        self.files
            .lock()
            .get(&(share.to_owned(), path.to_owned()))
            .map(|f| f.version.clone())
    }
}

impl Storage for MemFileStorage {
    fn share(&self, id: &str) -> Result<Arc<Share>> {
        if let Some(msg) = *self.fail_shares.lock() {
            return Err(Error::backend_message(msg));
        }
        if !self.shares.iter().any(|s| s == id) {
            return Err(Error::NotFound);
        }
        Ok(Arc::new(Self::share_metadata(id)))
    }
    fn shares(&self) -> Result<Vec<Share>> {
        if let Some(msg) = *self.fail_shares.lock() {
            return Err(Error::backend_message(msg));
        }
        Ok(self
            .shares
            .iter()
            .map(|id| Self::share_metadata(id))
            .collect())
    }
    fn list(&self, _: &str, _: &str, _: Option<&str>, _: usize) -> Result<Directory> {
        Err(Error::NotFound)
    }
    fn stat(&self, _: &str, _: &str) -> Result<Node> {
        Err(Error::NotFound)
    }
    fn download(&self, _: &str, _: &str, _: &str, _: &mut dyn Write) -> Result<()> {
        Err(Error::NotFound)
    }
    fn upload(&self, _: &str, _: &str, _: &mut dyn Read) -> Result<Node> {
        Err(Error::NotFound)
    }
    fn replace(&self, _: &str, _: &str, _: &str, _: &mut dyn Read, _: &str) -> Result<Node> {
        Err(Error::NotFound)
    }
    fn mkdir(&self, _: &str, _: &str) -> Result<()> {
        Err(Error::NotFound)
    }
    fn delete(&self, _: &str, _: &str, _: &str) -> Result<()> {
        Err(Error::NotFound)
    }
    fn copy(&self, _: &str, _: &str, _: &str, _: &str, _: &str, _: &AtomicBool) -> Result<Node> {
        Err(Error::NotFound)
    }
    fn move_item(
        &self,
        share: &str,
        path: &str,
        version: &str,
        target_share: &str,
        target: &str,
        _: &AtomicBool,
    ) -> Result<MoveOutcome> {
        self.move_calls.fetch_add(1, Ordering::SeqCst);
        let mut files = self.files.lock();
        let src_key = (share.to_owned(), path.to_owned());
        let entry = files.get(&src_key).ok_or(Error::NotFound)?;
        if entry.version != version {
            return Err(Error::Conflict("version mismatch".into()));
        }
        let moved = files.remove(&src_key).ok_or(Error::NotFound)?;
        files.insert((target_share.to_owned(), target.to_owned()), moved);
        Ok(MoveOutcome {
            source_removed: true,
        })
    }
}

pub(crate) struct MockIdp {
    issuer: String,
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

fn build_handler(auth: Arc<Authority>, storage: Arc<MemFileStorage>) -> ConsoleHttpHandler {
    ConsoleHttpHandler {
        authority: auth,
        containers: None,
        user_catalog: None,
        user_objects: Some(storage.clone()),
        user_files: Some(storage),
        user_usage: None,
        uploads: None,
        user_registry: None,
    }
}

fn post_json(uri: &str, payload: Value) -> Request<Full<Bytes>> {
    Request::builder()
        .method(http::Method::POST)
        .uri(uri)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(payload.to_string())))
        .unwrap()
}

#[tokio::test]
async fn authenticated_cookie_with_invalid_owner_cannot_create_branch() -> Result<()> {
    use crate::{
        branch_ops::InMemoryBranchBackend,
        shared::auth_gate::authorize_http_caller,
        user_ops::{UserApiError, tests::test_user_ops_with_authority},
    };
    use contracts::branch::{BranchId, BranchScope, CreateBranchReq};
    use gateway_kit::security::SecuritySyncTracker;

    let idp = MockIdp::start("AnOnYmOuS", &["operators"], "console").await;
    let auth = Authority::new(test_tables(), idp.config("console")).await?;
    upsert_role(
        &auth,
        "operator",
        &oidc_trust(&idp.issuer, "operators"),
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}"#,
    );
    let session = idp.login(&auth).await;
    let req = Request::get("/console/api/user/branches")
        .header("cookie", format!("gamja_session={}", session.cookie))
        .body(())
        .unwrap();
    let caller = authorize_http_caller(
        &auth,
        &SecuritySyncTracker::default(),
        req.method(),
        req.headers(),
        ORIGIN,
    )
    .await?;
    assert_eq!(caller.principal, "AnOnYmOuS");
    assert!(caller.authz_principal.is_none());

    let ops = test_user_ops_with_authority(auth)
        .with_branch_catalog(Arc::new(InMemoryBranchBackend::default()));
    let create = CreateBranchReq {
        branch_id: BranchId::parse("feature")?,
        parent_branch: None,
        scope: BranchScope::Bucket("shared-bucket".into()),
        as_of: None,
        owner: None,
    };
    assert!(matches!(
        ops.user_create_branch(&caller, create).await,
        Err(UserApiError::Forbidden(
            "invalid authenticated principal for branch authorization"
        ))
    ));
    assert!(ops.catalogs.branches.list_branches(None)?.is_empty());
    Ok(())
}

#[tokio::test]
async fn file_command_move_requires_source_read_and_leaves_source_unchanged_on_denial() {
    let idp = MockIdp::start("move-user", &["operators"], "console").await;
    let auth = Authority::new(test_tables(), idp.config("console"))
        .await
        .unwrap();
    let trust = oidc_trust(&idp.issuer, "operators");
    let storage = Arc::new(MemFileStorage::new(&["dataset-7"]));
    storage.seed("dataset-7", "private/secret.txt", b"top-secret", "v1");
    let handler = build_handler(auth.clone(), storage.clone());

    let denied_policies = [
        // Source delete + dest write/read, missing source read.
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"webdav:List","Resource":["arn:gamja:webdav:::share/dataset-7","arn:gamja:webdav:::share/dataset-7/*"]},{"Effect":"Allow","Action":"webdav:Delete","Resource":"arn:gamja:webdav:::share/dataset-7/private/*"},{"Effect":"Allow","Action":["webdav:Write","webdav:Read"],"Resource":"arn:gamja:webdav:::share/dataset-7/public/*"}]}"#,
        // Broad allow with explicit deny on source read.
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"webdav:*","Resource":["arn:gamja:webdav:::share/dataset-7","arn:gamja:webdav:::share/dataset-7/*"]},{"Effect":"Deny","Action":"webdav:Read","Resource":"arn:gamja:webdav:::share/dataset-7/private/*"}]}"#,
        // Source read + dest write, missing source delete.
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"webdav:List","Resource":["arn:gamja:webdav:::share/dataset-7","arn:gamja:webdav:::share/dataset-7/*"]},{"Effect":"Allow","Action":"webdav:Read","Resource":"arn:gamja:webdav:::share/dataset-7/private/*"},{"Effect":"Allow","Action":"webdav:Write","Resource":"arn:gamja:webdav:::share/dataset-7/public/*"}]}"#,
        // Source read + delete, missing destination write.
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"webdav:List","Resource":["arn:gamja:webdav:::share/dataset-7","arn:gamja:webdav:::share/dataset-7/*"]},{"Effect":"Allow","Action":["webdav:Read","webdav:Delete"],"Resource":"arn:gamja:webdav:::share/dataset-7/private/*"}]}"#,
    ];

    for policy in denied_policies {
        upsert_role(&auth, "files-mover", &trust, policy);
        let sess = idp.login(&auth).await;
        let req = post_json(
            "/console/api/user/files/command",
            json!({"operation":"move","share":"dataset-7","path":"private/secret.txt","version":"v1","target":"public/stolen.txt","target_share":"dataset-7"}),
        );
        let err = handler
            .file_response(
                req,
                &sess.cookie,
                &sess.csrf_token,
                "/console/api/user/files/command",
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, Error::Unauthorized),
            "expected Unauthorized, got {err:?}"
        );
        assert_eq!(storage.move_calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            storage
                .get_bytes("dataset-7", "private/secret.txt")
                .as_deref(),
            Some(b"top-secret".as_slice())
        );
        assert_eq!(
            storage
                .get_version("dataset-7", "private/secret.txt")
                .as_deref(),
            Some("v1")
        );
        assert!(
            storage
                .get_bytes("dataset-7", "public/stolen.txt")
                .is_none()
        );
    }

    // Source read + delete and destination write (without destination read) succeeds.
    upsert_role(
        &auth,
        "files-mover",
        &trust,
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"webdav:List","Resource":["arn:gamja:webdav:::share/dataset-7","arn:gamja:webdav:::share/dataset-7/*"]},{"Effect":"Allow","Action":["webdav:Read","webdav:Delete"],"Resource":"arn:gamja:webdav:::share/dataset-7/private/*"},{"Effect":"Allow","Action":"webdav:Write","Resource":"arn:gamja:webdav:::share/dataset-7/public/*"}]}"#,
    );
    let sess = idp.login(&auth).await;
    let resp = handler
        .file_response(
            post_json(
                "/console/api/user/files/command",
                json!({"operation":"move","share":"dataset-7","path":"private/secret.txt","version":"v1","target":"public/moved.txt","target_share":"dataset-7"}),
            ),
            &sess.cookie,
            &sess.csrf_token,
            "/console/api/user/files/command",
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), http::StatusCode::OK);
    let body: Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body["source_removed"], json!(true));
    assert_eq!(storage.move_calls.load(Ordering::SeqCst), 1);
    assert!(
        storage
            .get_bytes("dataset-7", "private/secret.txt")
            .is_none()
    );
    assert_eq!(
        storage
            .get_bytes("dataset-7", "public/moved.txt")
            .as_deref(),
        Some(b"top-secret".as_slice())
    );
}

#[tokio::test]
async fn object_command_move_requires_source_read_and_delete_consistently() {
    let idp = MockIdp::start("obj-user", &["operators"], "console").await;
    let auth = Authority::new(test_tables(), idp.config("console"))
        .await
        .unwrap();
    let trust = oidc_trust(&idp.issuer, "operators");
    let storage = Arc::new(MemFileStorage::new(&["bucket-a"]));
    storage.seed("bucket-a", "private/secret.bin", b"secret-obj", "v1");
    let handler = build_handler(auth.clone(), storage.clone());

    upsert_role(
        &auth,
        "obj-mover",
        &trust,
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:DeleteObject","Resource":"arn:aws:s3:::bucket-a/private/*"},{"Effect":"Allow","Action":["s3:PutObject","s3:GetObject"],"Resource":"arn:aws:s3:::bucket-a/public/*"}]}"#,
    );
    let sess = idp.login(&auth).await;
    let denied = handler
        .file_response(
            post_json(
                "/console/api/user/objects/command",
                json!({"operation":"move","share":"bucket-a","path":"private/secret.bin","version":"v1","target":"public/stolen.bin","target_share":"bucket-a"}),
            ),
            &sess.cookie,
            &sess.csrf_token,
            "/console/api/user/objects/command",
        )
        .await
        .unwrap_err();
    assert!(matches!(denied, Error::Unauthorized));
    assert_eq!(storage.move_calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        storage
            .get_bytes("bucket-a", "private/secret.bin")
            .as_deref(),
        Some(b"secret-obj".as_slice())
    );

    upsert_role(
        &auth,
        "obj-mover",
        &trust,
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","s3:DeleteObject"],"Resource":"arn:aws:s3:::bucket-a/private/*"},{"Effect":"Allow","Action":"s3:PutObject","Resource":"arn:aws:s3:::bucket-a/public/*"}]}"#,
    );
    let sess = idp.login(&auth).await;
    let resp = handler
        .file_response(
            post_json(
                "/console/api/user/objects/command",
                json!({"operation":"move","share":"bucket-a","path":"private/secret.bin","version":"v1","target":"public/moved.bin","target_share":"bucket-a"}),
            ),
            &sess.cookie,
            &sess.csrf_token,
            "/console/api/user/objects/command",
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), http::StatusCode::OK);
    assert_eq!(storage.move_calls.load(Ordering::SeqCst), 1);
    assert!(
        storage
            .get_bytes("bucket-a", "private/secret.bin")
            .is_none()
    );
    assert_eq!(
        storage.get_bytes("bucket-a", "public/moved.bin").as_deref(),
        Some(b"secret-obj".as_slice())
    );
}

#[tokio::test]
async fn file_list_can_move_requires_source_read_for_directories() {
    let mut cfg = Config::new(ORIGIN).unwrap();
    cfg.network.allow_insecure_loopback = true;
    let auth = Authority::new(test_tables(), cfg).await.unwrap();
    let trust = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"sts:AssumeRole"}]}"#;
    let q = Query {
        share: "dataset-7".into(),
        path: String::new(),
        after: None,
        limit: 20,
    };
    let dir_node = || Node {
        name: "private".into(),
        kind: "directory".into(),
        size: 0,
        modified_unix_seconds: 1,
        mode: 0o755,
        uid: 0,
        gid: 0,
        version: "d1".into(),
    };

    for (name, policy, expected_move) in [
        (
            "dir-del-only",
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"webdav:List","Resource":["arn:gamja:webdav:::share/dataset-7","arn:gamja:webdav:::share/dataset-7/*"]},{"Effect":"Allow","Action":"webdav:Delete","Resource":"arn:gamja:webdav:::share/dataset-7/private"}]}"#,
            false,
        ),
        (
            "dir-read-del",
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"webdav:List","Resource":["arn:gamja:webdav:::share/dataset-7","arn:gamja:webdav:::share/dataset-7/*"]},{"Effect":"Allow","Action":["webdav:Read","webdav:Delete"],"Resource":"arn:gamja:webdav:::share/dataset-7/private"}]}"#,
            true,
        ),
    ] {
        let role_arn = upsert_role(&auth, name, trust, policy);
        let principal = Principal::authenticated(AuthenticatedPrincipalSpec {
            kind: PrincipalKind::RoleSession,
            arn: role_arn.clone(),
            namespace: "root".into(),
            userid: name.into(),
            role_name: Some(name.into()),
            role_session_name: Some(name.into()),
            source_identity: None,
            issuer: Some("https://idp".into()),
            sub: Some(name.into()),
            aud: Vec::new(),
            tags: BTreeMap::new(),
            transitive_tag_keys: Vec::new(),
            claims: BTreeMap::new(),
            auth_method: AuthMethod::OidcCookie,
            expires_at: None,
            revocation_epoch: None,
            scim_active: true,
            access_key_id: None,
            service_account_id: None,
            peer_node_id: None,
        })
        .unwrap();
        let access = auth::user::Access {
            is_admin: false,
            principal: name.into(),
            upload_owner: name.into(),
            role: Some(role_arn),
            authz_principal: Some(principal),
            authorizer: auth.authorizer().clone(),
            registry_only: false,
            revision: None,
        };
        let mut entries = vec![dir_node()];
        let encoded = encode_file_entries(&access, &q, false, &mut entries).unwrap();
        assert_eq!(encoded.len(), 1);
        assert_eq!(encoded[0]["can_delete"], json!(true));
        assert_eq!(encoded[0]["can_move"], json!(expected_move));
    }
}
