#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::disallowed_methods,
    clippy::disallowed_types,
    clippy::too_many_arguments
)]
//! End-to-end HTTP integration tests for relocated `ConsoleHttpHandler` routes:
//! `/console/api/operations`, `/console/api/user/{catalog,usage,containers,files/*,objects/*,registry/*}`.

use auth::{
    Authority, Config, OidcConfig, PlatformTableClient,
    authz::{ActorAuthority, UpsertNamespaceInput, UpsertRoleInput},
    http::front_door::FrontDoorTransport,
    oidc::JwtAlgorithm,
    user::storage::{Directory, MoveOutcome, Node, Share, Storage},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::Bytes;
use contracts::{
    QUARANTINED_MSG,
    containers::{Container, Create, Directory as ContainerDirectory, Kind},
    registry::{Descriptor, Image, Manifest, Page as RegPage, Registry as RegMetadata},
    security_shield::QuarantinedPrincipal,
    test_support::MemTable,
    usage::{
        StorageSpaceKind, StorageSpaceUsage, StorageUsageProvider, StorageUsageReport,
        StorageUsageSummary, UsageScope,
    },
};
use ed25519_dalek::{SigningKey, pkcs8::EncodePrivateKey};
use gamja_console::{
    console_http::ConsoleHttpHandler,
    user_storage::{
        Catalog, Entry, Page,
        registry::{Grants, Registry},
    },
};
use gateway_kit::http::test_support::spawn_http;
use http_body_util::{BodyExt, Full};
use hyper::Response;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use model::{DatasetId, Error, Result};
use parking_lot::Mutex;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::SocketAddr,
    sync::{
        Arc, Condvar, Mutex as StdMutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};
use transport::http_client::{HttpClient, HttpRequest, HttpResponse};

const ORIGIN: &str = "http://127.0.0.1:33333";

fn mem_tables() -> PlatformTableClient {
    PlatformTableClient::from_unified(Arc::new(MemTable::new()))
}

fn secret(v: &str) -> zeroize::Zeroizing<String> {
    zeroize::Zeroizing::new(v.into())
}

fn form_body(pairs: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs.iter().copied())
        .finish()
}

fn seed_role(
    auth: &Authority,
    ns: &str,
    name: &str,
    trust_json: &str,
    policy_json: &str,
    allow_console_admin: bool,
) {
    let actor = ActorAuthority::root();
    if auth.authz_store().get_namespace(ns).unwrap().is_none() {
        auth.authz_store()
            .upsert_namespace(
                &actor,
                UpsertNamespaceInput {
                    namespace: ns.into(),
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
                namespace: ns.into(),
                name: name.into(),
                description: None,
                trust_policy_json: trust_json.into(),
                attached_policies: vec![],
                inline_policy_json: Some(policy_json.into()),
                permission_boundary: None,
                max_session_secs: 3600,
                allow_console_admin,
                enabled: true,
            },
        )
        .unwrap();
}

fn oidc_trust(issuer: &str, group: &str) -> String {
    json!({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": "*",
            "Action": "sts:AssumeRoleWithWebIdentity",
            "Condition": {
                "StringEquals": {
                    "gamja:issuer": issuer,
                    "gamja:claim/groups": [group]
                }
            }
        }]
    })
    .to_string()
}

struct MockIdp {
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
    async fn start_with(sub: &str, groups: &[&str], aud: &str) -> Self {
        let key = SigningKey::from_bytes(&[19u8; 32]);
        let jwk = json!({
            "kty": "OKP", "crv": "Ed25519", "kid": "test-key", "alg": "EdDSA", "use": "sig",
            "x": URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes()),
        });
        let jwks = json!({ "keys": [jwk] }).to_string();
        let flow: Arc<Mutex<Option<(String, String)>>> = Arc::new(Mutex::new(None));
        let sub = sub.to_owned();
        let aud = aud.to_owned();
        let grps: Vec<String> = groups.iter().map(|s| (*s).into()).collect();
        let flow_c = flow.clone();
        let (addr, task) = spawn_http(true, move |addr, _, req| {
            let (jwks, sub, aud, grps, flow, key) = (
                jwks.clone(),
                sub.clone(),
                aud.clone(),
                grps.clone(),
                flow_c.clone(),
                key.clone(),
            );
            async move {
                let iss = format!("http://{addr}");
                let disc = json!({
                    "issuer": iss,
                    "authorization_endpoint": format!("{iss}/authorize"),
                    "token_endpoint": format!("{iss}/token"),
                    "jwks_uri": format!("{iss}/jwks"),
                    "code_challenge_methods_supported": ["S256"],
                })
                .to_string();
                let (code, body) = match req.uri().path() {
                    "/.well-known/openid-configuration" => (200, disc),
                    "/jwks" => (200, jwks),
                    "/token" => {
                        let bytes = req.into_body().collect().await.unwrap().to_bytes();
                        let f: BTreeMap<_, _> =
                            url::form_urlencoded::parse(&bytes).into_owned().collect();
                        let (nonce, ch) = flow.lock().take().unwrap();
                        assert_eq!(
                            URL_SAFE_NO_PAD.encode(Sha256::digest(f["code_verifier"].as_bytes())),
                            ch
                        );
                        let now = model::time::now_secs();
                        let claims = json!({
                            "iss": iss, "sub": sub, "aud": aud,
                            "iat": now - 1, "exp": now + 600,
                            "groups": grps, "nonce": nonce,
                        });
                        let mut h = Header::new(Algorithm::EdDSA);
                        h.kid = Some("test-key".into());
                        let tok = jsonwebtoken::encode(
                            &h,
                            &claims,
                            &EncodingKey::from_ed_der(key.to_pkcs8_der().unwrap().as_bytes()),
                        )
                        .unwrap();
                        (200, json!({ "id_token": tok }).to_string())
                    }
                    _ => (404, "{}".into()),
                };
                Response::builder()
                    .status(code)
                    .header("content-type", "application/json")
                    .body(Full::new(Bytes::from(body)))
                    .unwrap()
            }
        })
        .await;
        let issuer = format!("http://{addr}");
        Self { issuer, flow, task }
    }

    fn config(&self, aud: &str, admin_pw: Option<&str>) -> Config {
        let mut cfg = Config::new(ORIGIN).unwrap();
        cfg.network.allow_insecure_loopback = true;
        cfg.providers.bootstrap_admin_password = admin_pw.map(secret);
        let mut oidc = OidcConfig::new(&self.issuer, aud);
        oidc.allowed_algorithms = vec![JwtAlgorithm::EdDSA];
        cfg.providers.oidc = Some(oidc);
        cfg
    }

    async fn login(&self, auth: &Authority) -> auth::ConsoleSession {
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

struct TestServer {
    task: tokio::task::JoinHandle<()>,
}
impl Drop for TestServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn serve_console(handler: Arc<ConsoleHttpHandler>) -> (TestServer, Http) {
    let (addr, task) = spawn_http(true, move |_, peer, req| {
        let h = handler.clone();
        async move {
            let transport = FrontDoorTransport::direct_plaintext(peer.ip());
            if ConsoleHttpHandler::handles_path(req.uri().path()) {
                h.handle_http_request(req, transport).await
            } else {
                h.authority.handle_http_request(req, transport).await
            }
        }
    })
    .await;
    (TestServer { task }, Http::new(addr))
}

struct Http {
    cli: HttpClient,
    base: String,
}
impl Http {
    fn new(addr: SocketAddr) -> Self {
        Self {
            cli: HttpClient::new(Default::default()).unwrap(),
            base: format!("http://{addr}"),
        }
    }
    fn get(&self, p: &str, ck: Option<&str>) -> HttpRequest {
        let mut r = HttpRequest::get(format!("{}{p}", self.base));
        if let Some(c) = ck {
            r = r.header("cookie", &format!("gamja_session={c}")).unwrap();
        }
        r
    }
    fn post_raw(&self, p: &str, s: Option<(&str, &str)>) -> HttpRequest {
        let mut r = HttpRequest::post(format!("{}{p}", self.base))
            .header("origin", ORIGIN)
            .unwrap();
        if let Some((ck, csrf)) = s {
            r = r.header("cookie", &format!("gamja_session={ck}")).unwrap();
            if !csrf.is_empty() {
                r = r.header("x-csrf-token", csrf).unwrap();
            }
        }
        r
    }
    fn post(&self, p: &str, s: Option<(&str, &str)>, b: Value) -> HttpRequest {
        self.post_raw(p, s).json(&b).unwrap()
    }
    async fn send(&self, req: HttpRequest) -> HttpResponse {
        self.cli.send(req).await.unwrap()
    }
    async fn get_st(&self, p: &str, ck: Option<&str>) -> u16 {
        self.send(self.get(p, ck)).await.status.as_u16()
    }
    async fn get_json(&self, p: &str, ck: Option<&str>) -> Value {
        self.send(self.get(p, ck)).await.json().unwrap()
    }
    async fn post_st(&self, p: &str, s: Option<(&str, &str)>, b: Value) -> u16 {
        self.send(self.post(p, s, b)).await.status.as_u16()
    }
    async fn post_json(&self, p: &str, s: Option<(&str, &str)>, b: Value) -> Value {
        self.send(self.post(p, s, b)).await.json().unwrap()
    }
}

struct TestCatalog(Arc<AtomicUsize>, bool);
impl Catalog for TestCatalog {
    fn buckets(&self) -> Vec<String> {
        vec!["data".into(), "private".into()]
    }
    fn list(&self, _: &str, pfx: &str, after: Option<&str>, lim: usize) -> Result<Page> {
        self.0.fetch_add(1, Ordering::SeqCst);
        let row = |key: String| Entry {
            key,
            size: 4,
            modified_unix_seconds: None,
            version: None,
            content_hash: None,
        };
        if !self.1 {
            return Ok(Page {
                objects: vec![row(format!("{pfx}file.bin"))],
                next_cursor: None,
            });
        }
        let mut ks: Vec<String> = [
            "docs/0000.txt",
            "docs/0001.txt",
            "docs0.txt",
            "hidden/p.csv",
            "last/z.txt",
            "other/file",
            "team/a_public.txt",
            "team/private/payroll.csv",
            "team/z.txt",
        ]
        .into_iter()
        .filter(|k| k.starts_with(pfx) && after.is_none_or(|a| *k > a))
        .take(lim + 1)
        .map(Into::into)
        .collect();
        let nc = (ks.len() > lim)
            .then(|| {
                ks.pop();
                ks.last().cloned()
            })
            .flatten();
        Ok(Page {
            objects: ks.into_iter().map(row).collect(),
            next_cursor: nc,
        })
    }
}

fn base_handler(authority: Arc<Authority>) -> ConsoleHttpHandler {
    ConsoleHttpHandler {
        authority,
        containers: None,
        user_catalog: None,
        user_objects: None,
        user_files: None,
        user_usage: None,
        uploads: None,
        user_registry: None,
        registry_region: "us-east-1".into(),
    }
}

#[tokio::test]
#[ignore = "million-object local latency check"]
async fn browser_million_bucket_pages() {
    struct Million(std::collections::BTreeSet<String>);
    impl Catalog for Million {
        fn buckets(&self) -> Vec<String> {
            vec!["data".into()]
        }
        fn list(&self, _: &str, _: &str, after: Option<&str>, limit: usize) -> Result<Page> {
            use std::ops::Bound::{Excluded, Unbounded};
            let mut keys = self
                .0
                .range::<str, _>((after.map_or(Unbounded, Excluded), Unbounded));
            let objects: Vec<_> = keys
                .by_ref()
                .take(limit)
                .map(|key| Entry {
                    key: key.clone(),
                    size: 8,
                    modified_unix_seconds: None,
                    version: None,
                    content_hash: None,
                })
                .collect();
            let next_cursor = keys
                .next()
                .and_then(|_| objects.last().map(|e| e.key.clone()));
            Ok(Page {
                objects,
                next_cursor,
            })
        }
    }
    let catalog = Million((0..1_000_000).map(|i| format!("obj-{i:06}")).collect());
    let idp = MockIdp::start_with("person-stable", &["operators"], "console").await;
    let auth = Authority::new(mem_tables(), idp.config("console", None))
        .await
        .unwrap();
    seed_role(
        &auth,
        "root",
        "v",
        &oidc_trust(&idp.issuer, "operators"),
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["cluster:Snapshot","s3:ListBucket","s3:GetObject"],"Resource":"*"}]}"#,
        true,
    );
    let sess = idp.login(&auth).await;
    let mut handler = base_handler(auth);
    handler.user_catalog = Some(Arc::new(catalog));
    let (_srv, h) = serve_console(Arc::new(handler)).await;
    let sp = Some((sess.cookie.as_str(), sess.csrf_token.as_str()));
    let url = "/console/api/user/catalog?browser=s3";
    let c = &h
        .post_json(
            url,
            sp,
            json!({"operation":"collections","container":"data"}),
        )
        .await["collections"][0];
    let mut cursor = Value::Null;
    for i in 0..5 {
        let start = std::time::Instant::now();
        let page = h
            .post_json(
                url,
                sp,
                json!({"operation":"page","request":{"collection":c,"limit":25,"cursor":cursor}}),
            )
            .await;
        let elapsed = start.elapsed();
        eprintln!("Bucket page {i} {elapsed:?}");
        assert!(elapsed < Duration::from_millis(300));
        assert_eq!(page["rows"][0][0]["value"], format!("obj-{:06}", i * 25));
        cursor = page["next_cursor"].clone();
        assert!(cursor.as_str().unwrap().starts_with("c1."));
    }
}

#[tokio::test]
async fn catalog_rbac_cursor_sealing_and_folder_pagination() {
    let idp = MockIdp::start_with("person-stable", &["operators"], "console").await;
    let (state, calls) = (mem_tables(), Arc::new(AtomicUsize::new(0)));
    let auth = Authority::new(state.clone(), idp.config("console", None))
        .await
        .unwrap();
    let trust = oidc_trust(&idp.issuer, "operators");
    seed_role(
        &auth,
        "root",
        "v",
        &trust,
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"cluster:Snapshot","Resource":"*"},{"Effect":"Allow","Action":"s3:ListBucket","Resource":"arn:aws:s3:::data"},{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::data/*"},{"Effect":"Deny","Action":"s3:GetObject","Resource":["arn:aws:s3:::data/team/private/*","arn:aws:s3:::data/hidden/*","arn:aws:s3:::data/other/*"]}]}"#,
        true,
    );
    let (sess, other) = (idp.login(&auth).await, idp.login(&auth).await);
    let mut handler = base_handler(auth.clone());
    handler.user_catalog = Some(Arc::new(TestCatalog(calls.clone(), true)));
    let (_srv, h) = serve_console(Arc::new(handler)).await;
    let sp = Some((sess.cookie.as_str(), sess.csrf_token.as_str()));
    let cat = "/console/api/user/catalog";
    let browser = "/console/api/user/catalog?browser=s3";
    let c = &h
        .post_json(
            browser,
            sp,
            json!({"operation":"collections","container":"data"}),
        )
        .await["collections"][0];
    assert_eq!(h.post_st(browser,sp,json!({"operation":"item","collection":c,"key":{"values":[["key",{"type":"string","value":"hidden/p.csv"}]]}})).await,403);
    assert_eq!(
        h.post_st(
            browser,
            sp,
            json!({"operation":"page","request":{"collection":c,"limit":1,"cursor":"raw"}})
        )
        .await,
        400
    );

    assert_eq!(
        h.get_json(cat, Some(&sess.cookie)).await["buckets"],
        json!(["data"])
    );
    let page = h
        .post_json(cat, sp, json!({"bucket":"data","prefix":"team/","limit":2}))
        .await;
    let cur = page["next_cursor"].as_str().unwrap();
    assert!(
        page["objects"][0]["key"] == "team/a_public.txt"
            && cur.starts_with("c1.")
            && !cur.contains("payroll")
    );
    assert_eq!(
        h.post_json(
            cat,
            sp,
            json!({"bucket":"data","prefix":"team/","limit":2,"after":cur})
        )
        .await["objects"][0]["key"],
        "team/z.txt"
    );

    let before = calls.load(Ordering::SeqCst);
    let mut tamp = cur.as_bytes().to_vec();
    tamp[20] = if tamp[20] == b'A' { b'B' } else { b'A' };
    assert_eq!(
        h.post_st(cat, Some((&sess.cookie, "wrong")), json!({"bucket":"data"}))
            .await,
        401
    );
    assert_eq!(h.post_st(cat, sp, json!({"bucket":"private"})).await, 401);
    for bad in [
        json!({"bucket":"data","after":"raw"}),
        json!({"bucket":"data","prefix":"other/","after":cur}),
        json!({"bucket":"data","prefix":"team/","after":String::from_utf8(tamp).unwrap()}),
    ] {
        assert_eq!(h.post_st(cat, sp, bad).await, 400);
    }
    assert_eq!(
        h.post_st(
            cat,
            Some((&other.cookie, &other.csrf_token)),
            json!({"bucket":"data","prefix":"team/","after":cur})
        )
        .await,
        400
    );
    assert_eq!(calls.load(Ordering::SeqCst), before);

    let fp1 = h
        .post_json(cat, sp, json!({"bucket":"data","folders":true,"limit":1}))
        .await;
    let fcur = fp1["next_cursor"].as_str().unwrap();
    assert!(fp1["prefixes"] == json!(["docs/"]) && fp1["objects"] == json!([]));
    assert_eq!(
        h.post_st(
            cat,
            sp,
            json!({"bucket":"data","folders":false,"limit":1,"after":fcur})
        )
        .await,
        400
    );
    assert_eq!(
        h.post_json(
            cat,
            sp,
            json!({"bucket":"data","folders":true,"limit":1,"after":fcur})
        )
        .await["objects"][0]["key"],
        "docs0.txt"
    );
}

#[derive(Clone)]
struct Item {
    node: Node,
    data: Vec<u8>,
}
struct Tree {
    ids: Vec<String>,
    items: StdMutex<BTreeMap<String, Item>>,
    rev: AtomicUsize,
    calls: AtomicUsize,
    ro: AtomicBool,
    gate: Option<Arc<(StdMutex<bool>, Condvar)>>,
    starts: AtomicUsize,
}
impl Tree {
    fn new(ids: &[&str]) -> Self {
        let mut items = BTreeMap::new();
        for id in ids {
            for p in ["", "docs"] {
                items.insert(
                    format!("{id}/{p}"),
                    Item {
                        node: mk_node(p, "directory", 0, "1"),
                        data: vec![],
                    },
                );
            }
        }
        Self {
            ids: ids.iter().map(|s| (*s).into()).collect(),
            items: StdMutex::new(items),
            rev: AtomicUsize::new(1),
            calls: AtomicUsize::new(0),
            ro: AtomicBool::new(false),
            gate: None,
            starts: AtomicUsize::new(0),
        }
    }
    fn key(&self, id: &str, path: &str) -> Result<String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        auth::user::storage::validate_path(path)?;
        if !self.ids.iter().any(|i| i == id) {
            return Err(Error::NotFound);
        }
        Ok(format!("{id}/{path}"))
    }
    fn put(&self, id: &str, path: &str, kind: &str, data: Vec<u8>) -> Result<Node> {
        let k = self.key(id, path)?;
        let mut items = self.items.lock().unwrap();
        if items.contains_key(&k) {
            return Err(Error::Conflict("exists".into()));
        }
        let ver = (self.rev.fetch_add(1, Ordering::SeqCst) + 1).to_string();
        let n = mk_node(path, kind, data.len() as u64, &ver);
        items.insert(
            k,
            Item {
                node: n.clone(),
                data,
            },
        );
        Ok(n)
    }
    fn writable(&self) -> Result<()> {
        if self.ro.load(Ordering::SeqCst) {
            Err(Error::Unauthorized)
        } else {
            Ok(())
        }
    }
}
fn mk_node(path: &str, kind: &str, size: u64, version: &str) -> Node {
    Node {
        name: path.rsplit('/').next().unwrap_or("").into(),
        kind: kind.into(),
        size,
        modified_unix_seconds: 1_700_000_000,
        mode: 0o755,
        uid: 1000,
        gid: 1000,
        version: version.into(),
    }
}
fn mk_share(id: &str, ro: bool) -> Share {
    Share {
        id: id.into(),
        name: id.into(),
        host: "127.0.0.1".into(),
        port: 2049,
        read_only: ro,
        export_path: "/".into(),
    }
}
impl Storage for Tree {
    fn share(&self, id: &str) -> Result<Arc<Share>> {
        if !self.ids.iter().any(|s| s == id) {
            return Err(Error::NotFound);
        }
        Ok(Arc::new(mk_share(id, self.ro.load(Ordering::SeqCst))))
    }
    fn shares(&self) -> Result<Vec<Share>> {
        Ok(self
            .ids
            .iter()
            .map(|id| mk_share(id, self.ro.load(Ordering::SeqCst)))
            .collect())
    }
    fn list(&self, _: &str, _: &str, _: Option<&str>, _: usize) -> Result<Directory> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(Directory {
            entries: vec![],
            next_cursor: None,
            version: "1".into(),
        })
    }
    fn stat(&self, id: &str, path: &str) -> Result<Node> {
        let k = self.key(id, path)?;
        self.items
            .lock()
            .unwrap()
            .get(&k)
            .map(|v| v.node.clone())
            .ok_or(Error::NotFound)
    }
    fn download(&self, id: &str, path: &str, ver: &str, out: &mut dyn Write) -> Result<()> {
        let k = self.key(id, path)?;
        let item = self
            .items
            .lock()
            .unwrap()
            .get(&k)
            .cloned()
            .ok_or(Error::NotFound)?;
        if item.node.version != ver {
            return Err(Error::Conflict("version".into()));
        }
        for ch in item.data.chunks(32 * 1024) {
            out.write_all(ch)?;
        }
        Ok(())
    }
    fn upload(&self, id: &str, path: &str, input: &mut dyn Read) -> Result<Node> {
        self.writable()?;
        self.starts.fetch_add(1, Ordering::SeqCst);
        if let Some(g) = &self.gate {
            let mut open = g.0.lock().unwrap();
            while !*open {
                open = g.1.wait(open).unwrap();
            }
        }
        let mut bytes = vec![];
        input.read_to_end(&mut bytes)?;
        self.put(id, path, "file", bytes)
    }
    fn replace(&self, _: &str, _: &str, _: &str, _: &mut dyn Read, _: &str) -> Result<Node> {
        Err(Error::NotFound)
    }
    fn mkdir(&self, _: &str, _: &str) -> Result<()> {
        Ok(())
    }
    fn delete(&self, id: &str, path: &str, ver: &str) -> Result<()> {
        self.writable()?;
        let k = self.key(id, path)?;
        let mut items = self.items.lock().unwrap();
        if items.get(&k).ok_or(Error::NotFound)?.node.version != ver {
            return Err(Error::Conflict("version".into()));
        }
        items.remove(&k);
        Ok(())
    }
    fn copy(
        &self,
        id: &str,
        path: &str,
        ver: &str,
        to: &str,
        tgt: &str,
        cancel: &AtomicBool,
    ) -> Result<Node> {
        self.writable()?;
        let k = self.key(id, path)?;
        let item = self
            .items
            .lock()
            .unwrap()
            .get(&k)
            .cloned()
            .ok_or(Error::NotFound)?;
        if item.node.version != ver || cancel.load(Ordering::SeqCst) {
            return Err(Error::Conflict("vc".into()));
        }
        self.put(to, tgt, "file", item.data)
    }
    fn move_item(
        &self,
        id: &str,
        path: &str,
        ver: &str,
        to: &str,
        tgt: &str,
        cancel: &AtomicBool,
    ) -> Result<MoveOutcome> {
        self.copy(id, path, ver, to, tgt, cancel)?;
        self.delete(id, path, ver)?;
        Ok(MoveOutcome {
            source_removed: true,
        })
    }
}

#[test]
fn file_and_object_http_streaming_isolation_and_cancel_lease() {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(3)
        .build()
        .unwrap()
        .block_on(async {
            let idp = MockIdp::start_with("person-stable", &["operators"], "console").await;
            let tree = Arc::new(Tree::new(&["dataset-7", "data", "private"]));
            let auth = Authority::new(mem_tables(), idp.config("console", None))
                .await
                .unwrap();
            seed_role(
                &auth,
                "root",
                "files-user",
                &oidc_trust(&idp.issuer, "operators"),
                r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"webdav:List","Resource":["arn:gamja:webdav:::share/dataset-7","arn:gamja:webdav:::share/dataset-7/","arn:gamja:webdav:::share/dataset-7/*"]},{"Effect":"Allow","Action":"webdav:*","Resource":"arn:gamja:webdav:::share/dataset-7/docs/*"},{"Effect":"Allow","Action":"s3:*","Resource":"arn:aws:s3:::data/docs/*"}]}"#,
                false,
            );
            let sess = idp.login(&auth).await;
            let sc = Some((sess.cookie.as_str(), sess.csrf_token.as_str()));
            let mut handler = base_handler(auth.clone());
            handler.user_files = Some(tree.clone());
            handler.user_objects = Some(tree.clone());
            let (srv, h) = serve_console(Arc::new(handler)).await;

            let sh = h
                .get_json("/console/api/user/files/shares", Some(&sess.cookie))
                .await;
            assert!(
                sh["shares"].as_array().unwrap().len() == 1
                    && sh["shares"][0]["id"] == "dataset-7"
            );

            let payload = vec![37u8; 2 * 1024 * 1024 + 17];
            for (k, id) in [("files", "dataset-7"), ("objects", "data")] {
                let p = format!("/console/api/user/{k}");
                let up = h
                    .send(
                        h.post_raw(&format!("{p}/upload?share={id}&path=docs%2Fbody"), sc)
                            .body(payload.clone()),
                    )
                    .await;
                assert_eq!(up.status, 201);
                let ver = up.json::<Value>().unwrap()["version"]
                    .as_str()
                    .unwrap()
                    .to_owned();
                let q = form_body(&[("share", id), ("path", "docs/body"), ("version", &ver)]);
                let dl = h
                    .send(h.get(&format!("{p}/download?{q}"), Some(&sess.cookie)))
                    .await;
                assert!(
                    dl.status == 200
                        && dl.headers["content-disposition"]
                            .to_str()
                            .unwrap()
                            .starts_with("attachment")
                        && dl.body.as_ref() == payload
                );
                assert_eq!(
                    h.send(
                        h.post_raw(&format!("{p}/upload?share={id}&path=docs%2Fbody"), sc)
                            .body("x")
                    )
                    .await
                    .status
                    .as_u16(),
                    409
                );
                let cmd = format!("{p}/command");
                assert_eq!(
                    h.post_st(
                        &cmd,
                        sc,
                        json!({"operation":"copy","share":id,"path":"docs/body","version":ver,"target":"docs/copied","target_share":id})
                    )
                    .await,
                    200
                );
                assert_eq!(
                    h.post_st(
                        &cmd,
                        sc,
                        json!({"operation":"move","share":id,"path":"docs/body","version":ver,"target":"docs/moved","target_share":id})
                    )
                    .await,
                    200
                );
                let moved = tree.stat(id, "docs/moved").unwrap();
                assert!(tree.stat(id, "docs/body").is_err());
                assert_eq!(
                    h.post_st(
                        &cmd,
                        sc,
                        json!({"operation":"delete","share":id,"path":"docs/moved","version":"stale"})
                    )
                    .await,
                    409
                );
                assert_eq!(
                    h.post_st(
                        &cmd,
                        sc,
                        json!({"operation":"delete","share":id,"path":"docs/moved","version":moved.version})
                    )
                    .await,
                    200
                );
            }
            let b = tree.calls.load(Ordering::SeqCst);
            assert_eq!(
                h.post_st(
                    "/console/api/user/files/list",
                    sc,
                    json!({"share":"private","path":"docs"})
                )
                .await,
                401
            );
            assert_eq!(
                h.post_st(
                    "/console/api/user/files/mkdir",
                    sc,
                    json!({"share":"dataset-7","path":"../outside"})
                )
                .await,
                400
            );
            assert_eq!(tree.calls.load(Ordering::SeqCst), b);
            tree.ro.store(true, Ordering::SeqCst);
            assert_eq!(
                h.send(
                    h.post_raw(
                        "/console/api/user/files/upload?share=dataset-7&path=docs%2Fdenied",
                        sc
                    )
                    .body("data")
                )
                .await
                .status
                .as_u16(),
                401
            );
            drop(srv);
            auth.quiesce(Duration::from_secs(2)).await.unwrap();

            // Concurrency slot saturation (429) while /auth/session stays responsive + cancelled upload retains lease.
            let gate = Arc::new((StdMutex::new(false), Condvar::new()));
            struct OpenGate(Arc<(StdMutex<bool>, Condvar)>);
            impl Drop for OpenGate {
                fn drop(&mut self) {
                    *self.0.0.lock().unwrap() = true;
                    self.0.1.notify_all();
                }
            }
            let _gg = OpenGate(gate.clone());
            let mut gt = Tree::new(&["dataset-7"]);
            gt.gate = Some(gate.clone());
            let gated = Arc::new(gt);
            let charged = Arc::new(AtomicUsize::new(0));
            struct Lease(Arc<AtomicUsize>, usize);
            impl Drop for Lease {
                fn drop(&mut self) {
                    self.0.fetch_sub(self.1, Ordering::SeqCst);
                }
            }
            let mut cfg = idp.config("console", None);
            let obs = charged.clone();
            cfg.ports.memory_reserve = Some(Arc::new(move |n| {
                obs.fetch_add(n, Ordering::SeqCst);
                Ok(Box::new(Lease(obs.clone(), n)))
            }));
            let auth = Authority::new(mem_tables(), cfg).await.unwrap();
            seed_role(
                &auth,
                "root",
                "files-user",
                &oidc_trust(&idp.issuer, "operators"),
                r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"webdav:List","Resource":["arn:gamja:webdav:::share/dataset-7","arn:gamja:webdav:::share/dataset-7/","arn:gamja:webdav:::share/dataset-7/*"]},{"Effect":"Allow","Action":"webdav:*","Resource":"arn:gamja:webdav:::share/dataset-7/docs/*"}]}"#,
                false,
            );
            let sess = idp.login(&auth).await;
            let sc = Some((sess.cookie.as_str(), sess.csrf_token.as_str()));
            let mut handler = base_handler(auth.clone());
            handler.user_files = Some(gated.clone());
            let (srv, h) = serve_console(Arc::new(handler)).await;

            let tasks: Vec<_> = ["one", "two"]
                .into_iter()
                .map(|n| {
                    let cli = h.cli.clone();
                    let req = h
                        .post_raw(
                            &format!("/console/api/user/files/upload?share=dataset-7&path=docs%2F{n}"),
                            sc,
                        )
                        .body("data");
                    tokio::spawn(async move { cli.send(req).await.unwrap().status.as_u16() })
                })
                .collect();
            tokio::time::timeout(Duration::from_secs(2), async {
                while gated.starts.load(Ordering::SeqCst) < 2 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            assert_eq!(
                h.send(
                    h.post_raw(
                        "/console/api/user/files/upload?share=dataset-7&path=docs%2Fthree",
                        sc
                    )
                    .body("data")
                )
                .await
                .status
                .as_u16(),
                429
            );
            assert_eq!(
                tokio::time::timeout(
                    Duration::from_secs(1),
                    h.get_st("/auth/session", Some(&sess.cookie))
                )
                .await
                .unwrap(),
                200
            );
            assert!(charged.load(Ordering::SeqCst) > 0);
            *gate.0.lock().unwrap() = true;
            gate.1.notify_all();
            for t in tasks {
                assert_eq!(t.await.unwrap(), 201);
            }
            drop(srv);
            auth.quiesce(Duration::from_secs(2)).await.unwrap();
            assert_eq!(charged.load(Ordering::SeqCst), 0);
        });
}

struct MockContainers;
impl ContainerDirectory for MockContainers {
    fn containers(&self, _: Kind) -> Result<Vec<Container>> {
        Ok(vec![])
    }
    fn create(&self, r: Create) -> Result<Container> {
        Ok(Container {
            id: r.name.clone(),
            name: r.name,
            kind: r.kind,
            dataset: 1,
            revision: 1,
            slot: 0,
            read_only: r.read_only,
            creation_token: None,
        })
    }
    fn delete(&self, _: Kind, _: &str, _: u64) -> Result<()> {
        Ok(())
    }
    fn enter(&self, _: DatasetId) -> Result<Box<dyn Send + Sync>> {
        Ok(Box::new(()))
    }
}

#[tokio::test]
async fn quarantine_blocks_console_http_mutations_and_reads_when_configured() {
    let idp = MockIdp::start_with("mallory", &["devs"], "gamja-console").await;
    let auth = Authority::new(mem_tables(), idp.config("gamja-console", None))
        .await
        .unwrap();
    seed_role(
        &auth,
        "gamja",
        "dev-rw",
        &oidc_trust(&idp.issuer, "devs"),
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:*","webdav:*"],"Resource":"*"}]}"#,
        false,
    );
    let sess = idp.login(&auth).await;
    let sc = Some((sess.cookie.as_str(), sess.csrf_token.as_str()));
    let mut handler = base_handler(auth.clone());
    handler.user_files = Some(Arc::new(Tree::new(&["share-a"])));
    handler.containers = Some(Arc::new(MockContainers));
    let (_srv, h) = serve_console(Arc::new(handler)).await;

    assert_eq!(
        h.post_st(
            "/console/api/user/files/mkdir",
            sc,
            json!({"share":"share-a","path":"pre"})
        )
        .await,
        200
    );

    auth.quarantine_principal(QuarantinedPrincipal {
        target: contracts::security_shield::QuarantineTarget {
            principal_id: "mallory".into(),
            reason: "ransomware".into(),
            worm_lock_id: Some("worm-42".into()),
        },
        incident_id: "inc-42".into(),
        quarantined_at_ms: 2_000_000,
        quarantined_by: "shield".into(),
    })
    .unwrap();
    for (p, body) in [
        (
            "/console/api/user/files/mkdir",
            json!({"share":"share-a","path":"evil"}),
        ),
        (
            "/console/api/user/containers",
            json!({"operation":"create","kind":"bucket","name":"evil-bkt"}),
        ),
    ] {
        let r = h.send(h.post(p, sc, body)).await;
        assert!(r.status == 403 && r.text().unwrap() == QUARANTINED_MSG);
    }
    assert_eq!(
        h.post_st(
            "/console/api/user/files/list",
            sc,
            json!({"share":"share-a","path":""})
        )
        .await,
        200
    );
    auth.set_quarantine_block_reads(true);
    assert_eq!(
        h.post_st(
            "/console/api/user/files/list",
            sc,
            json!({"share":"share-a","path":""})
        )
        .await,
        403
    );
    assert!(auth.unquarantine_principal("mallory").is_some());
    assert_eq!(
        h.post_st(
            "/console/api/user/files/mkdir",
            sc,
            json!({"share":"share-a","path":"clean"})
        )
        .await,
        200
    );
}

struct MockReg {
    calls: AtomicUsize,
    native_delete: AtomicBool,
}
impl RegMetadata for MockReg {
    fn repositories(&self, _: &str, _: Option<&str>, _: usize) -> Result<RegPage<String>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(RegPage {
            items: vec!["private".into(), "team/app".into()],
            next_cursor: Some("z-private".into()),
        })
    }
    fn images(&self, _: &str, _: bool, _: Option<&str>, _: usize) -> Result<RegPage<Image>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(RegPage {
            items: vec![Image {
                reference: "latest".into(),
                digest: format!("sha256:{}", "a".repeat(64)),
                revision: "b".repeat(64),
                media_type: "application/vnd.oci.image.manifest.v1+json".into(),
                manifest_bytes: 256,
            }],
            next_cursor: None,
        })
    }
    fn manifest(&self, _: &str, _: &str) -> Result<Manifest> {
        Ok(Manifest {
            image: Image {
                reference: "latest".into(),
                digest: format!("sha256:{}", "a".repeat(64)),
                revision: "1".into(),
                media_type: "application/vnd.oci.image.manifest.v1+json".into(),
                manifest_bytes: 128,
            },
            image_bytes: Some(2048),
            created: None,
            platforms: vec![],
            layers: vec![Descriptor {
                digest: "sha256:l1".into(),
                media_type: "application/vnd.oci.image.layer.v1.tar+gzip".into(),
                size: 2048,
            }],
            descriptors_truncated: false,
            artifact_type: None,
            subject: None,
            annotations: BTreeMap::new(),
            manifest_preview: String::new(),
            manifest_truncated: false,
        })
    }
    fn create_repository(&self, _: &str) -> Result<()> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    fn delete(&self, _: &str, _: &str, _: &str) -> Result<()> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}
impl Registry for MockReg {
    fn endpoint(&self) -> &str {
        "https://registry.example"
    }
    fn policy_revision(&self) -> &str {
        "native-policy-v1"
    }
    fn grants(&self, id: &auth::identity::Identity, repo: Option<&str>) -> Grants {
        let sel = id.groups.iter().any(|g| g == "operators");
        let perm = sel && repo == Some("team/app");
        Grants {
            any_access: sel,
            any_pull: sel,
            any_push: sel,
            catalog: sel,
            pull: perm,
            push: perm,
            delete: perm && self.native_delete.load(Ordering::SeqCst),
            pull_aliases: vec!["reader".into()],
            push_aliases: vec!["writer".into()],
        }
    }
}

#[tokio::test]
async fn registry_http_enforces_native_grants_and_iam_intersection() {
    let idp = MockIdp::start_with("person-stable", &["operators"], "console").await;
    let reg = Arc::new(MockReg {
        calls: AtomicUsize::new(0),
        native_delete: AtomicBool::new(false),
    });
    let auth = Authority::new(mem_tables(), idp.config("console", None))
        .await
        .unwrap();
    seed_role(
        &auth,
        "root",
        "reg-reader",
        &oidc_trust(&idp.issuer, "operators"),
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"registry:Catalog","Resource":"arn:gamja:registry:us-east-1:root:catalog"},{"Effect":"Allow","Action":"registry:Pull","Resource":"arn:gamja:registry:us-east-1:root:repository/team/*"},{"Effect":"Deny","Action":"registry:Delete","Resource":"*"}]}"#,
        false,
    );
    let sess = idp.login(&auth).await;
    let sc = Some((sess.cookie.as_str(), sess.csrf_token.as_str()));
    let mut handler = base_handler(auth);
    handler.user_registry = Some(reg.clone());
    let (_srv, h) = serve_console(Arc::new(handler)).await;

    let (q, cmd) = (
        "/console/api/user/registry/query",
        "/console/api/user/registry/command",
    );
    let del = json!({"operation":"delete","repository":"team/app","reference":"latest","revision":"b".repeat(64)});
    let page = h.post_json(q, sc, json!({})).await;
    let cur = page["next_cursor"].as_str().unwrap();
    assert!(
        page["items"] == json!(["team/app"])
            && page["can_create"] == false
            && !cur.contains("private")
    );
    let b = reg.calls.load(Ordering::SeqCst);
    assert_eq!(
        h.post_st(q, sc, json!({"prefix":"team/","after":cur}))
            .await,
        400
    );
    assert_eq!(
        h.post_st(
            cmd,
            sc,
            json!({"operation":"create","repository":"team/app"})
        )
        .await,
        401
    );
    assert_eq!(h.post_st(cmd, sc, del).await, 401);
    assert_eq!(reg.calls.load(Ordering::SeqCst), b);
    assert_eq!(
        h.post_st(q, sc, json!({"repository":"private","is_admin":true}))
            .await,
        400
    );

    // Unscoped legacy registry policies must be rejected by the console registry HTTP handler.
    let legacy_idp = MockIdp::start_with("person-legacy", &["legacy-ops"], "console").await;
    let legacy_auth = Authority::new(mem_tables(), legacy_idp.config("console", None))
        .await
        .unwrap();
    seed_role(
        &legacy_auth,
        "root",
        "reg-legacy",
        &oidc_trust(&legacy_idp.issuer, "legacy-ops"),
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"registry:Catalog","Resource":"arn:gamja:registry:::catalog"},{"Effect":"Allow","Action":"registry:Pull","Resource":"arn:gamja:registry:::repository/team/*"}]}"#,
        false,
    );
    let legacy_sess = legacy_idp.login(&legacy_auth).await;
    let legacy_sc = Some((legacy_sess.cookie.as_str(), legacy_sess.csrf_token.as_str()));
    let mut legacy_handler = base_handler(legacy_auth);
    legacy_handler.user_registry = Some(reg.clone());
    let (_legacy_srv, legacy_h) = serve_console(Arc::new(legacy_handler)).await;
    let denied_page = legacy_h.post_json(q, legacy_sc, json!({})).await;
    assert_eq!(denied_page["can_catalog"], false);
    assert_eq!(denied_page["items"], json!([]));
    assert_eq!(
        legacy_h
            .post_st(
                q,
                legacy_sc,
                json!({"repository":"team/app","reference":"latest"})
            )
            .await,
        401
    );
}

struct UsageCatalog(BTreeMap<String, Vec<(String, u64)>>);
impl Catalog for UsageCatalog {
    fn buckets(&self) -> Vec<String> {
        self.0.keys().cloned().collect()
    }
    fn list(&self, bkt: &str, pfx: &str, after: Option<&str>, lim: usize) -> Result<Page> {
        let mut objs: Vec<_> = self
            .0
            .get(bkt)
            .ok_or(Error::NotFound)?
            .iter()
            .filter(|(k, _)| k.starts_with(pfx) && after.is_none_or(|a| k.as_str() > a))
            .take(lim + 1)
            .map(|(k, sz)| Entry {
                key: k.clone(),
                size: *sz,
                modified_unix_seconds: Some(1_700_000_000),
                version: None,
                content_hash: None,
            })
            .collect();
        let next_cursor = (objs.len() > lim)
            .then(|| {
                objs.pop();
                objs.last().map(|e| e.key.clone())
            })
            .flatten();
        Ok(Page {
            objects: objs,
            next_cursor,
        })
    }
}

struct LeakyUsage(Vec<StorageSpaceUsage>);
impl StorageUsageProvider for LeakyUsage {
    fn collect_usage(&self, _: &UsageScope) -> Result<StorageUsageReport> {
        Ok(StorageUsageReport {
            summary: StorageUsageSummary::from_spaces(&self.0, false, 1_794_582_000_000),
            spaces: self.0.clone(),
        })
    }
}

fn sp(
    kind: StorageSpaceKind,
    id: &str,
    lb: u64,
    sb: Option<u64>,
    items: u64,
    trunc: bool,
) -> StorageSpaceUsage {
    StorageSpaceUsage {
        kind,
        id: id.into(),
        name: id.into(),
        dataset: None,
        logical_bytes: Some(lb),
        stored_bytes: sb,
        item_count: Some(items),
        truncated: trunc,
        read_only: false,
        owner: None,
        updated_at_ms: Some(1_700_000_000_000),
    }
}

#[tokio::test]
async fn user_usage_enforces_rbac_wildcards_and_degraded_without_rollup_provider() {
    let pw = "StrongPass!123456";
    let idp = MockIdp::start_with("charlie", &["one-char"], "console").await;
    let auth = Authority::new(mem_tables(), idp.config("console", Some(pw)))
        .await
        .unwrap();
    seed_role(
        &auth,
        "123456789012",
        "one-char",
        &oidc_trust(&idp.issuer, "one-char"),
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:ListBucket","Resource":"arn:aws:s3:::shared"},{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::shared/?"}]}"#,
        false,
    );

    // 1. IAM `?` wildcard never leaks whole-bucket bytes, and admin sees full rollup.
    let mut handler = base_handler(auth.clone());
    handler.user_catalog = Some(Arc::new(UsageCatalog(BTreeMap::from([(
        "shared".into(),
        vec![("a".into(), 111), ("secret.bin".into(), 9_999_999)],
    )]))));
    handler.user_usage = Some(Arc::new(LeakyUsage(vec![
        sp(
            StorageSpaceKind::Bucket,
            "shared",
            10_000_110,
            Some(5_000_000),
            2,
            false,
        ),
        sp(
            StorageSpaceKind::Bucket,
            "secret-bucket",
            8_888_888,
            None,
            99,
            true,
        ),
    ])));
    let (_srv, h) = serve_console(Arc::new(handler)).await;
    assert_eq!(h.get_st("/console/api/user/usage", None).await, 401);

    let sess = idp.login(&auth).await;
    let body = h
        .get_json("/console/api/user/usage", Some(&sess.cookie))
        .await;
    assert_eq!(body["spaces"].as_array().unwrap().len(), 1);
    assert!(
        body["spaces"][0]["logical_bytes"] == 111
            && body["spaces"][0]["item_count"] == 1
            && body["spaces"][0]["stored_bytes"].is_null()
    );

    let admin = auth
        .local_login("127.0.0.1".parse().unwrap(), "admin", secret(pw))
        .await
        .unwrap();
    let adm = h
        .get_json("/console/api/user/usage", Some(&admin.cookie))
        .await;
    assert!(adm["spaces"].as_array().unwrap().len() == 2 && adm["summary"]["truncated"] == true);

    // 2. Without a rollup provider, returns explicit degraded/empty state without O(N) fallback scans.
    let degraded = base_handler(auth.clone());
    let (_srv2, h2) = serve_console(Arc::new(degraded)).await;
    let deg = h2
        .get_json("/console/api/user/usage", Some(&sess.cookie))
        .await;
    assert!(
        deg["spaces"].as_array().unwrap().is_empty()
            && deg["summary"]["truncated"] == true
            && deg["summary"]["total_logical_bytes"].is_null()
    );
}

#[tokio::test]
async fn user_console_entry_redirects_to_user_portal_and_serves_only_user_assets() {
    let pw = "StrongPass!123456";
    let idp = MockIdp::start_with("alice-portal", &["portal-member"], "console").await;
    let auth = Authority::new(mem_tables(), idp.config("console", Some(pw)))
        .await
        .unwrap();
    seed_role(
        &auth,
        "123456789012",
        "portal-member",
        &oidc_trust(&idp.issuer, "portal-member"),
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:ListBucket","Resource":"arn:aws:s3:::*"}]}"#,
        false,
    );

    let handler = base_handler(auth.clone());
    let (_srv, h) = serve_console(Arc::new(handler)).await;

    // 1. `gamja-console-user` redirects the bare console entry `/console/` to `/console/user/`
    //    (303 preserves client-side hash deep links such as `/console/#/account`).
    let user_sess = idp.login(&auth).await;
    assert!(!user_sess.is_admin);
    let entry = h.send(h.get("/console/", Some(&user_sess.cookie))).await;
    assert_eq!(entry.status.as_u16(), 303);
    assert_eq!(
        entry.headers.get("location").and_then(|v| v.to_str().ok()),
        Some("/console/user/"),
        "non-admin session at /console/ must redirect to /console/user/"
    );
    assert_eq!(
        entry
            .headers
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );

    // 2. `/console/user` normalizes to `/console/user/` and serves the embedded User Portal bundle.
    let norm = h
        .send(h.get("/console/user", Some(&user_sess.cookie)))
        .await;
    assert_eq!(norm.status.as_u16(), 303);
    assert_eq!(
        norm.headers.get("location").and_then(|v| v.to_str().ok()),
        Some("/console/user/")
    );

    let portal = h
        .send(h.get("/console/user/", Some(&user_sess.cookie)))
        .await;
    assert_eq!(portal.status.as_u16(), 200);
    let expected_user_html = dashboard::assets::get_user_asset("/console/")
        .unwrap()
        .bytes;
    assert_eq!(portal.body.as_ref(), expected_user_html);
    let portal_html = std::str::from_utf8(&portal.body).unwrap();
    assert!(portal_html.contains("./assets/console.js"));
    assert!(portal_html.contains("./assets/console.css"));

    // 3. Relative user bundle assets resolve under `/console/user/assets/*` and serve user JS/CSS.
    let user_js = h
        .send(h.get("/console/user/assets/console.js", Some(&user_sess.cookie)))
        .await;
    assert_eq!(user_js.status.as_u16(), 200);
    let expected_user_js = dashboard::assets::get_user_asset("/console/assets/console.js")
        .unwrap()
        .bytes;
    let admin_js = dashboard::assets::get_admin_asset("/console/assets/console.js")
        .unwrap()
        .bytes;
    assert_eq!(user_js.body.as_ref(), expected_user_js);
    assert_ne!(user_js.body.as_ref(), admin_js);

    let user_css = h
        .send(h.get("/console/user/assets/console.css", Some(&user_sess.cookie)))
        .await;
    assert_eq!(user_css.status.as_u16(), 200);
    assert_eq!(
        user_css.body.as_ref(),
        dashboard::assets::get_user_asset("/console/assets/console.css")
            .unwrap()
            .bytes
    );
}
