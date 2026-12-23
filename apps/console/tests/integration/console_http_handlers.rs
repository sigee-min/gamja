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
    Authority, Config, PlatformTableClient,
    authz::{ActorAuthority, UpsertNamespaceInput, UpsertRoleInput},
    http::front_door::FrontDoorTransport,
    test_support::MockOidcIdp,
    user::storage::{Directory, MoveOutcome, Node, Share, Storage},
};
use contracts_test_support::MemTable;
use gamja_console::{
    console_http::ConsoleHttpHandler,
    user_storage::{Catalog, Entry, Page},
};
use gateway_kit::http::test_support::spawn_http;
use model::{Error, Result};
use serde_json::{Value, json};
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

async fn start_idp(sub: &str, groups: &[&str], aud: &str) -> MockOidcIdp {
    MockOidcIdp::builder()
        .ed25519([19u8; 32], "test-key")
        .subject(sub)
        .groups(groups)
        .audience(aud)
        .start()
        .await
}

fn idp_config(idp: &MockOidcIdp, aud: &str, admin_pw: Option<&str>) -> Config {
    let mut cfg = Config::new(ORIGIN).unwrap();
    cfg.network.allow_insecure_loopback = true;
    cfg.providers.bootstrap_admin_password = admin_pw.map(secret);
    cfg.providers.oidc = Some(idp.oidc_config_for(aud));
    cfg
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
    let idp = start_idp("person-stable", &["operators"], "console").await;
    let auth = Authority::new(mem_tables(), idp_config(&idp, "console", None))
        .await
        .unwrap();
    let ext = auth.active_external_auth();
    auth.publish_registration(0, &ext).await.unwrap();
    seed_role(
        &auth,
        "root",
        "v",
        &oidc_trust(&idp.issuer, "operators"),
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["cluster:Snapshot","s3:ListBucket","s3:GetObject"],"Resource":"*"}]}"#,
        true,
    );
    let sess = idp.login(&auth).await.unwrap();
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
    let idp = start_idp("person-stable", &["operators"], "console").await;
    let (state, calls) = (mem_tables(), Arc::new(AtomicUsize::new(0)));
    let auth = Authority::new(state.clone(), idp_config(&idp, "console", None))
        .await
        .unwrap();
    let ext = auth.active_external_auth();
    auth.publish_registration(0, &ext).await.unwrap();
    let trust = oidc_trust(&idp.issuer, "operators");
    seed_role(
        &auth,
        "root",
        "v",
        &trust,
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"cluster:Snapshot","Resource":"*"},{"Effect":"Allow","Action":"s3:ListBucket","Resource":"arn:aws:s3:::data"},{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::data/*"},{"Effect":"Deny","Action":"s3:GetObject","Resource":["arn:aws:s3:::data/team/private/*","arn:aws:s3:::data/hidden/*","arn:aws:s3:::data/other/*"]}]}"#,
        true,
    );
    let (sess, other) = (
        idp.login(&auth).await.unwrap(),
        idp.login(&auth).await.unwrap(),
    );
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
            let idp = start_idp("person-stable", &["operators"], "console").await;
            let tree = Arc::new(Tree::new(&["dataset-7", "data", "private"]));
            let auth = Authority::new(mem_tables(), idp_config(&idp, "console", None))
                .await
                .unwrap();
            auth.publish_registration(0, &auth.active_external_auth()).await.unwrap();
            seed_role(
                &auth,
                "root",
                "files-user",
                &oidc_trust(&idp.issuer, "operators"),
                r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"webdav:List","Resource":["arn:gamja:webdav:::share/dataset-7","arn:gamja:webdav:::share/dataset-7/","arn:gamja:webdav:::share/dataset-7/*"]},{"Effect":"Allow","Action":"webdav:*","Resource":"arn:gamja:webdav:::share/dataset-7/docs/*"},{"Effect":"Allow","Action":"s3:*","Resource":"arn:aws:s3:::data/docs/*"}]}"#,
                false,
            );
            let sess = idp.login(&auth).await.unwrap();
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
            let mut cfg = idp_config(&idp, "console", None);
            let obs = charged.clone();
            cfg.ports.memory_reserve = Some(Arc::new(move |n| {
                obs.fetch_add(n, Ordering::SeqCst);
                Ok(Box::new(Lease(obs.clone(), n)))
            }));
            let auth = Authority::new(mem_tables(), cfg).await.unwrap();
            auth.publish_registration(0, &auth.active_external_auth()).await.unwrap();
            seed_role(
                &auth,
                "root",
                "files-user",
                &oidc_trust(&idp.issuer, "operators"),
                r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"webdav:List","Resource":["arn:gamja:webdav:::share/dataset-7","arn:gamja:webdav:::share/dataset-7/","arn:gamja:webdav:::share/dataset-7/*"]},{"Effect":"Allow","Action":"webdav:*","Resource":"arn:gamja:webdav:::share/dataset-7/docs/*"}]}"#,
                false,
            );
            let sess = idp.login(&auth).await.unwrap();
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

#[tokio::test]
async fn a_direct_start_registers_static_providers_and_keeps_newer_state() -> Result<()> {
    let idp = start_idp("person-stable", &["operators"], "console").await;
    let h = super::common::DirectHarness::start("pw-direct-providers-1", None, None, None).await?;
    let mut cfg = gamja_console::ConsoleConfig::default();
    (cfg.public_origin, cfg.allow_insecure_loopback) = (ORIGIN.into(), true);
    cfg.auth.oidc = serde_json::from_value(
        json!({"issuer": idp.issuer, "client_id": "console", "allowed_algorithms": ["EdDSA"]}),
    )
    .ok();
    let boot = gamja_console::config::BootstrapSettings {
        node_id: Some("console-test".into()),
        agent_addr: Some(h.rpc_server.address().to_string()),
        tls_dir: Some(h._dir.path().join("direct-tls")),
        ..Default::default()
    };
    cfg.base.bind = "127.0.0.1:0".parse().unwrap();
    (cfg.base.metrics_bind, cfg.base.bootstrap) = (None, Some(boot));
    let node = gamja_console::ConsoleAdminNode::start(cfg.clone()).await?;
    let auth = node.authority().unwrap();
    let trust = oidc_trust(&idp.issuer, "operators");
    let deny = r#"{"Statement":[{"Effect":"Deny","Action":"*","Resource":"*"}]}"#;
    seed_role(auth, "root", "br", &trust, deny, false);
    idp.login(auth).await?;
    let newer = auth.active_external_auth();
    auth.publish_registration(1, &newer).await?;
    node.shutdown().await?;
    let node = gamja_console::ConsoleAdminNode::start(cfg).await?;
    let auth = node.authority().unwrap();
    assert!(auth.active_external_auth().oidc.is_none());
    node.shutdown().await?;
    h.shutdown().await
}

#[tokio::test]
async fn admin_route_binding_precedence_and_fail_closed_contract() -> Result<()> {
    let pw = "pw-admin-binding-123";
    let h = super::common::DirectHarness::start(pw, None, None, None).await?;
    let adm = super::common::Session::login_local(&h.origin, pw).await;
    adm.run_cases(
        r#"
GET /console/api/admin/shield/policy | 404
GET /console/api/admin/shield/status | 503
HEAD /console/api/ops/doctor | 404
POST /console/api/hooks/delete | 404
POST /console/api/hooks//delete | 404
POST /console/api/admin/ops/preview | 400 | not-json
GET /console/api/admin/branches | 400
GET /console/api/admin/autorag/dlq | 400
GET /console/api/admin/autorag/p1/dlq | 400
GET /console/api/ops/telemetry | 503
GET /console/api/ops/telemetry?window=5m | 503
GET /console/api/ops/telemetry?window=1d | 400
GET /console/api/ops/telemetry?window= | 400
GET /console/api/snapshot | 200 | - | {}
GET /console/api/cluster/snapshot | 200 | - | {}
GET /console/api/admin/unknown | 404
GET /auth/v1/authz/roles | 200 | - | {}
"#,
    )
    .await;
    let anon = super::common::Session::anon();
    for p in [
        "/console/api/admin/shield/policy",
        "/console/api/admin/autorag/dlq",
        "/console/api/admin/branches",
        "/console/api/admin/branches?kind=bucket&target=%20",
        "/console/api/ops/telemetry?window=1d",
        "/console/api/events/outbox?since_seq=bad&limit=bad",
        "/console/api/events/stream?once=typo",
    ] {
        let r = anon
            .send(HttpRequest::get(format!("{}{p}", h.origin)))
            .await
            .unwrap();
        assert_eq!(r.status.as_u16(), 401, "anon GET {p}");
    }
    h.shutdown().await
}

#[tokio::test]
async fn user_route_binding_precedence_and_fail_closed_contract() -> Result<()> {
    use super::common::{DirectHarness, Session, route_url};
    let h = DirectHarness::start("pw-user-binding-123", None, None, None).await?;
    let user = Session::login_local(&h.origin, "pw-user-binding-123").await;
    user.run_cases(
        "GET /console/api/user/unknown | 404
HEAD /console/api/user/stack-branches | 404
HEAD /console/api/user/endpoints | 404
GET /console/api/user/objects/copy | 404
GET /console/api/user/objects/summary | 400
GET /console/api/user/kv/containers | 404
POST /console/api/user/kv/containers/extra | 404
GET /console/api/user/autorag/bucket/get | 400
DELETE /console/api/user/autorag/bucket/get | 404
GET /console/api/user/rdb | 404
POST /console/api/user/rdb/unknown | 404
POST /console/api/user/tables/orders/items/delete | 400 | not-json
GET /console/api/user/endpoints | 200 | - | {}
GET /console/api/user/catalog | 200 | - | {}",
    )
    .await;
    let (anon, ua) = (Session::anon(), h.node.user.http_addr());
    for l in "GET /console/api/user/rdb 401\nGET /console/api/user/rdb/config 401\nPOST /console/api/user/rdb/unknown 401\nPOST /console/api/user/kv/containers 401\nGET /console/api/user/tables 401\nGET /console/api/user/volumes 401\nGET /console/api/user/webhooks 401\nGET /console/api/user/autorag/dlq 401\nGET /console/api/user/events/stream 401\nGET /console/api/user/objects/summary?bucket=b1 401\nGET /console/api/snapshot 404\nGET /auth/v1/authz/roles 404".lines() {
        let mut s = l.split(' ');
        let (m, p, exp) = (s.next().unwrap(), s.next().unwrap(), s.next().unwrap().parse::<u16>().unwrap());
        let mut r = HttpRequest::new(m.parse().unwrap(), format!("https://{ua}{p}"));
        if m == "POST" { r = r.header("origin", &h.origin).unwrap(); }
        assert_eq!(anon.send(r).await.unwrap().status.as_u16(), exp, "{m} {p}");
    }
    let bad_put = HttpRequest::post(route_url(&h.origin, "/console/api/user/tables/o/items/put"))
        .header("origin", &h.origin)
        .unwrap()
        .header("cookie", &user.cookie)
        .unwrap()
        .header("x-csrf-token", &user.csrf)
        .unwrap()
        .header("x-gamja-as-of", "123")
        .unwrap()
        .json(&json!({}))
        .unwrap();
    let bad_get = HttpRequest::get(route_url(&h.origin, "/console/api/user/tables"))
        .header("cookie", &user.cookie)
        .unwrap()
        .header("x-gamja-as-of", "123")
        .unwrap();
    for r in [bad_put, bad_get] {
        assert_eq!(user.client.send(r).await.unwrap().status.as_u16(), 400);
    }
    h.shutdown().await?;
    // Conflicting explicit `main` vs named branch selectors must fail closed (400) before dispatch.
    use super::common::{cluster_ca_pem, cluster_leaf, edge_client};
    use contracts::{branch::*, branch_rpc::*, controller::PeerRole, table::*};
    use contracts_test_support::{MemCatalog, StaticAgentTelemetry};
    type BrStats = Arc<StdMutex<([usize; 3], Option<(Option<String>, Option<u64>)>)>>;
    struct Br(Arc<MemTable>, Arc<MemTable>, BranchOwner, BrStats);
    macro_rules! br_impl {
        (tap $($m:ident($r:ty)->$o:ty;)*) => { $(fn $m(&self, r: &$r) -> Result<$o> { if r.table_id == TableId(7) { let mut s = self.3.lock().unwrap(); s.0[0] += 1; s.1 = Some((None, None)); } self.0.$m(r) })* };
        (raw $($m:ident($r:ty)->$o:ty;)*) => { $(fn $m(&self, r: &$r) -> Result<$o> { self.0.$m(r) })* };
        (val $($m:ident($r:ty)->$o:ty;)*) => { $(fn $m(&self, r: $r) -> Result<$o> { self.0.$m(r) })* };
        (br $s:expr, $r:expr; $($v:ident=>$m:ident),*) => { match $r { $(BranchTableRpcReq::$v { req, ctx } => { { let mut st = $s.3.lock().unwrap(); st.0[0] += 1; st.1 = Some((ctx.branch_name.clone(), ctx.as_of_ms)); } BranchTableRpcResp::$v((if ctx.branch_name.as_deref() == Some("stage") { &$s.1 } else { &$s.0 }).$m(&req)?) },)* _ => return Err(Error::NotFound) } };
    }
    impl TablePort for Br {
        br_impl!(tap put_item(PutItemReq)->PutItemResp; get_item(GetItemReq)->GetItemResp; update_item(UpdateItemReq)->UpdateItemResp; delete_item(DeleteItemReq)->DeleteItemResp; query(QueryReq)->QueryResp;);
        br_impl!(raw batch_get(BatchGetReq)->BatchGetResp; batch_write(BatchWriteReq)->BatchWriteResp; transact_write(TransactWriteReq)->TransactWriteResp; prepare_transact_item(PrepareTransactReq)->PrepareTransactResp; commit_transact(CommitTransactReq)->(); abort_transact(AbortTransactReq)->(););
        br_impl!(val table_metrics(TableId)->TableMetricsSnapshot;);
    }
    impl TableScanPort for Br {
        br_impl!(tap scan(ScanReq)->ScanResp;);
    }
    impl transport::BranchRpcHandler for Br {
        fn handle_branch(&self, r: BranchRpcReq) -> Result<BranchRpcResp> {
            let mut s = self.3.lock().unwrap();
            let mk = |id: &str, scope: BranchScope, owner: Option<&BranchOwner>| {
                serde_json::from_value(json!({"branch_id":id,"scope":scope,"base_generation":1,"base_timestamp_ms":1,"created_at_ms":1,"overlay_key_count":0,"status":"active","owner":owner})).unwrap()
            };
            s.0[1 + usize::from(matches!(r, BranchRpcReq::ResolveAsOf(_)))] += 1;
            if matches!(&r, BranchRpcReq::DiffBranches(d) if d.cursor.as_deref() == Some("bad-reply"))
            {
                return Ok(BranchRpcResp::Unit);
            }
            Ok(match r {
                BranchRpcReq::ListBranches { scope } => BranchRpcResp::Branches([mk("feat-1", BranchScope::Bucket("b1".into()), Some(&self.2)), mk("feat-2", BranchScope::Table("t1".into()), Some(&self.2))].into_iter().filter(|b: &BranchRef| scope.as_ref().is_none_or(|w| &b.scope == w)).collect()),
                BranchRpcReq::GetBranch(b) => BranchRpcResp::Branch((b.as_str() != "absent").then(|| mk(b.as_str(), BranchScope::Table("orders".into()), Some(&self.2)))),
                BranchRpcReq::CreateBranch(c) => BranchRpcResp::CreatedBranch(mk(c.branch_id.as_str(), c.scope, c.owner.as_ref())),
                BranchRpcReq::DiffBranches(_) => BranchRpcResp::Diff(DiffPage { entries: vec![], next_cursor: Some("nc".into()) }),
                BranchRpcReq::MergeBranch(m) => BranchRpcResp::Merge(serde_json::from_value(json!({"merge_id":m.merge_id.unwrap_or_else(|| "mid".into()),"source_branch":m.source_branch,"target_branch":m.target_branch,"strategy":m.strategy,"applied":1,"skipped":0,"conflicts":[],"committed_generation":2,"merged_at_ms":1})).unwrap()),
                BranchRpcReq::DeleteBranch(_) => BranchRpcResp::Unit,
                BranchRpcReq::ResolveAsOf(p) => BranchRpcResp::ResolvedGen(match p { AsOfPoint::Latest => 1, AsOfPoint::TimestampMs(t) => 1000 + t, AsOfPoint::Generation(g) => 2000 + g }),
                _ => return Err(Error::NotFound),
            })
        }
        fn handle_table_branch(&self, r: BranchTableRpcReq) -> Result<BranchTableRpcResp> {
            Ok(
                br_impl!(br self, r; PutItem=>put_item, GetItem=>get_item, UpdateItem=>update_item, DeleteItem=>delete_item, Query=>query, Scan=>scan),
            )
        }
        fn handle_stack_branch(&self, _: StackBranchRpcReq) -> Result<StackBranchRpcResp> {
            Err(Error::NotFound)
        }
    }
    let idp = start_idp("br-user", &["operators"], "console").await;
    let main_t = Arc::new(MemTable::new());
    let stage_t = Arc::new(MemTable::new());
    let calls = Arc::new(StdMutex::new(([0usize; 3], None)));
    let schema: TableSchema = serde_json::from_str(r#"{"id":7,"name":"orders","ownership":{"User":{"namespace":"root"}},"key_schema":{"partition_key":{"name":"pk","kind":"String"},"sort_key":null},"lsis":[],"gsis":[],"vector_indexes":[],"sparse_indexes":[],"payload_indexes":[],"multi_vector_indexes":[],"ttl":null,"throughput":{"read_capacity_units":0,"write_capacity_units":0},"created_at_ms":1,"incarnation":0,"stream_specification":null,"schema_version":0}"#).unwrap();
    let get_k: GetItemReq = serde_json::from_str(r#"{"table_id":7,"key":{"pk":{"String":"k"},"sk":null},"consistent_read":false,"projection_expr":null,"expr_attr_names":{}}"#).unwrap();
    for (t, v) in [(&main_t, "main-v"), (&stage_t, "stage-v")] {
        t.create_table(&schema)?;
        t.put_item(&serde_json::from_str(&format!(r#"{{"table_id":7,"item":{{"pk":{{"S":"k"}},"v":{{"S":"{v}"}}}},"condition":null,"return_values":"None"}}"#)).unwrap())?;
    }
    let (dir, ca) = (tempfile::tempdir()?, cluster_ca_pem());
    let (ac, ak) = cluster_leaf(PeerRole::Agent, "a");
    let (cc, ck) = cluster_leaf(PeerRole::Console, "c");
    transport::bootstrap::write_pki_files_atomic(dir.path(), &ca, &cc, &ck)?;
    let owner = BranchOwner::parse(format!("v1 {} root sub br-user", idp.issuer))?;
    let br = Arc::new(Br(
        main_t.clone(),
        stage_t.clone(),
        owner.clone(),
        calls.clone(),
    ));
    let mut sc = transport::ServerConfig::mtls("127.0.0.1:0".parse().unwrap());
    (sc.allow_console_admin, sc.max_connections) = (true, 64);
    let ts = transport::TableServices::new(br.clone()).with_scan(br.clone());
    let ts = ts
        .with_directory(main_t.clone())
        .with_platform_ensure(main_t);
    let cat = transport::CatalogServices::new(Arc::new(MemCatalog::new(vec![])));
    let tel = Arc::new(StaticAgentTelemetry::new("a", "127.0.0.1:0"));
    let svcs = transport::MultiplexServices::default()
        .with_table(ts)
        .with_catalog(cat)
        .with_agent_admin(tel);
    let svcs = svcs.with_extension(&transport::BranchRpcExtension::new(br.clone()))?;
    let ag = transport::start_multiplex_tls(sc, svcs, &ac, &ak, &ca)?;
    let mut cfg = gamja_console::ConsoleConfig::default();
    (cfg.public_origin, cfg.allow_insecure_loopback) = (ORIGIN.into(), true);
    cfg.auth.bootstrap_admin_password = Some("pw-br-123456".into());
    let mut boot = gamja_console::config::BootstrapSettings::default();
    (boot.node_id, boot.agent_addr) = (Some("c".into()), Some(ag.address().to_string()));
    boot.tls_dir = Some(dir.path().to_path_buf());
    cfg.base.bootstrap = Some(boot);
    use contracts::{
        controller::{AgentRecord, ReplicaGroupRecord},
        ops::{ClusterTelemetrySummary, RollupWindow},
        replication::ReplicaId,
    };
    use transport::{ControllerHttpResponse as Chr, control::TelemetryQueryRequest};
    let (ct, ctk) = cluster_leaf(PeerRole::Controller, "ctrl");
    let (tel_seen, outbox_seen, rep) = (
        Arc::new(StdMutex::new(Vec::<RollupWindow>::new())),
        Arc::new(StdMutex::new(Vec::<(u64, usize)>::new())),
        ReplicaId([1; 16]).to_hex(),
    );
    let (ts, os, ag_addr) = (tel_seen.clone(), outbox_seen.clone(), ag.address());
    let agents: Vec<AgentRecord> = serde_json::from_value(json!([{"replica_id":rep,"pool_id":"pool-a","node_id":"a","rack":"r","rpc_addr":ag_addr.to_string(),"role":"primary","node_state":"active","labels":{},"last_heartbeat_ms":1}])).unwrap();
    let groups: Vec<ReplicaGroupRecord> = serde_json::from_value(json!([{"group_id":MemTable::GROUP_ID.to_hex(),"leader_replica":rep,"term":1,"members":[rep],"erasure":null,"last_promotion_ms":1,"sub_quorum_fail_closed":false}])).unwrap();
    let api: Arc<transport::ControllerHandler> = Arc::new(move |req| {
        let (ts, os, agents, groups) = (ts.clone(), os.clone(), agents.clone(), groups.clone());
        Box::pin(async move {
            if req.path == "/v1/ctrl/watch-delta" {
                let body = contracts_test_support::watch_delta_snapshot_body(
                    &req.body, 1, &agents, &groups,
                )
                .unwrap();
                Chr::binary(200, body)
            } else if req.path == "/v1/ctrl/ops/telemetry" {
                let p: TelemetryQueryRequest = serde_json::from_slice(&req.body).unwrap();
                ts.lock().unwrap().push(p.window);
                let out = ClusterTelemetrySummary {
                    window: p.window,
                    ..Default::default()
                };
                Chr::json(200, serde_json::to_vec(&out).unwrap())
            } else if req.path == "/v1/ctrl/events/outbox" {
                let p: transport::control::OutboxListRequest =
                    serde_json::from_slice(&req.body).unwrap();
                os.lock().unwrap().push((p.since_seq, p.limit));
                let recs: Vec<_> = (1u64..=2)
                    .filter(|s| *s > p.since_seq)
                    .take(p.limit)
                    .map(|seq| contracts::events::OutboxEventRecord {
                        seq,
                        event: contracts::events::CloudEvent::new(
                            format!("e{seq}"),
                            "gamja/ctrl",
                            "cluster.degraded",
                            1,
                            "c",
                            contracts::events::EventSeverity::Warning,
                            json!({}),
                        ),
                        created_at_ms: 1,
                    })
                    .collect();
                Chr::json(200, serde_json::to_vec(&recs).unwrap())
            } else {
                Chr::json(
                    404,
                    transport::http_json::encode_status_error_body(404, "not found"),
                )
            }
        })
    });
    let svc = transport::MultiplexServices::default().with_controller_api(api);
    let ctrl = transport::start_controller_tls(
        transport::ServerConfig::mtls("127.0.0.1:0".parse().unwrap()),
        svc,
        &ct,
        &ctk,
        &ca,
    )?;
    let (mut acfg, trust) = (cfg.clone(), oidc_trust(&idp.issuer, "operators"));
    (acfg.base.bind, acfg.base.metrics_bind) = ("127.0.0.1:0".parse().unwrap(), None);
    let mut aboot = gamja_console::config::BootstrapSettings::default();
    (aboot.node_id, aboot.controller_seeds, aboot.pki_dir) = (
        Some("c".into()),
        vec![format!("https://{}", ctrl.address())],
        Some(dir.path().to_path_buf()),
    );
    acfg.base.bootstrap = Some(aboot);
    let unode = gamja_console::ConsoleUserNode::start(cfg).await?;
    let anode = gamja_console::ConsoleAdminNode::start(acfg).await?;
    let auth = unode.authority().unwrap().clone();
    let aauth = anode.authority().unwrap().clone();
    let oidc = Some(idp.oidc_config_for("console"));
    let ext = auth::ExternalAuthState {
        oidc,
        ..Default::default()
    };
    auth.reload_external_auth(ext.clone()).await?;
    aauth.reload_external_auth(ext.clone()).await?;
    aauth.publish_registration(0, &ext).await?;
    let pol = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["tables-console:*","dynamodb:*"],"Resource":"*"},{"Effect":"Deny","Action":"tables-console:Write","Resource":"arn:gamja:table:us-east-1:root:table/ro"},{"Effect":"Allow","Action":"branch:GetBranch","Resource":["arn:gamja:branch::root:stack/stage","arn:gamja:branch::root:stack/absent"]}]}"#;
    let apol = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["branch:*","system:Metrics","cluster:EventsRead"],"Resource":"*"}]}"#;
    seed_role(&auth, "root", "br", &trust, pol, false);
    let sess = idp.login(&auth).await?;
    let cli = edge_client();
    for row in "POST|orders/items/query|x-gamja-branch=main|{\"mode\":\"get\",\"pk\":\"k\",\"branch_name\":\"stage\"}|400|-|0,0,0,-,-\nPOST|orders/items/query|x-gamja-branch=stage|{\"mode\":\"get\",\"pk\":\"k\",\"branch_name\":\"main\"}|400|-|0,1,0,-,-\nPOST|orders/items/put|x-gamja-branch=main|{\"item\":{\"pk\":{\"S\":\"k\"},\"v\":{\"S\":\"x\"}},\"branch_name\":\"stage\"}|400|-|0,0,0,-,-\nPOST|orders/items/put|x-gamja-branch=stage|{\"item\":{\"pk\":{\"S\":\"k\"},\"v\":{\"S\":\"x\"}},\"branch_name\":\"main\"}|400|-|0,1,0,-,-\nPOST|orders/items/update|x-gamja-branch=main|{\"key\":{\"pk\":{\"S\":\"k\"}},\"set\":{\"v\":{\"S\":\"x\"}},\"remove\":[],\"branch_name\":\"stage\"}|400|-|0,0,0,-,-\nPOST|orders/items/update|x-gamja-branch=stage|{\"key\":{\"pk\":{\"S\":\"k\"}},\"set\":{\"v\":{\"S\":\"x\"}},\"remove\":[],\"branch_name\":\"main\"}|400|-|0,1,0,-,-\nPOST|orders/items/delete|x-gamja-branch=main|{\"key\":{\"pk\":{\"S\":\"k\"}},\"branch_name\":\"stage\"}|400|-|0,0,0,-,-\nPOST|orders/items/delete|x-gamja-branch=stage|{\"key\":{\"pk\":{\"S\":\"k\"}},\"branch_name\":\"main\"}|400|-|0,1,0,-,-\nPOST|orders/items/query|x-gamja-branch=main|{\"mode\":\"get\",\"pk\":\"k\",\"branch_name\":\"main\"}|200|main-v|1,0,0,-,-\nPOST|orders/items/query|x-gamja-branch= main |{\"mode\":\"get\",\"pk\":\"k\",\"branch_name\":\"   \"}|200|main-v|1,0,0,-,-\nPOST|orders/items/query|x-gamja-branch=stage|{\"mode\":\"get\",\"pk\":\"k\",\"branch_name\":\"stage\"}|200|stage-v|1,1,0,stage,-\nPOST|orders/items/query|-|{\"mode\":\"get\",\"pk\":\"k\"}|200|main-v|1,0,0,-,-\nPOST|orders/items/query|x-gamja-branch=main|{\"mode\":\"get\",\"pk\":\"k\"}|200|main-v|1,0,0,-,-\nPOST|orders/items/query|x-gamja-branch=stage|{\"mode\":\"get\",\"pk\":\"k\"}|200|stage-v|1,1,0,stage,-\nPOST|orders/items/query|-|{\"mode\":\"get\",\"pk\":\"k\",\"branch_name\":\"main\"}|200|main-v|1,0,0,-,-\nPOST|orders/items/query|-|{\"mode\":\"get\",\"pk\":\"k\",\"branch_name\":\"stage\"}|200|stage-v|1,1,0,stage,-\nPOST|orders/items/query|x-gamja-branch=stage|{\"mode\":\"scan\"}|200|stage-v|1,1,0,stage,-\nPOST|orders/items/query|x-gamja-branch=stage|{\"mode\":\"query\",\"pk\":\"k\"}|200|stage-v|1,1,0,stage,-\nPOST|orders/items/query|x-gamja-as-of=123|{\"mode\":\"get\",\"pk\":\"k\"}|200|main-v|1,0,1,-,123\nPOST|orders/items/query|x-gamja-as-of=123|{\"mode\":\"get\",\"pk\":\"k\",\"as_of_ms\":123}|200|main-v|1,0,1,-,123\nPOST|orders/items/query|x-gamja-as-of=123|{\"mode\":\"get\",\"pk\":\"k\",\"as_of_ms\":456}|400|-|0,0,0,-,-\nPOST|orders/items/put|x-gamja-branch=stage|{\"item\":{\"pk\":{\"S\":\"w\"},\"v\":{\"S\":\"p\"}}}|200|-|1,1,0,stage,-\nPOST|orders/items/update|x-gamja-branch=stage|{\"key\":{\"pk\":{\"S\":\"w\"}},\"set\":{\"v\":{\"S\":\"u\"}},\"remove\":[]}|200|-|1,1,0,stage,-\nPOST|orders/items/delete|x-gamja-branch=stage|{\"key\":{\"pk\":{\"S\":\"w\"}}}|200|-|1,1,0,stage,-\nPOST|orders/items/put|-|{\"item\":{\"pk\":{\"S\":\"w\"},\"v\":{\"S\":\"x\"}},\"as_of_ms\":123}|400|-|0,0,0,-,-\nPOST|orders/items/update|-|{\"key\":{\"pk\":{\"S\":\"w\"}},\"set\":{\"v\":{\"S\":\"x\"}},\"remove\":[],\"as_of_ms\":123}|400|-|0,0,0,-,-\nPOST|orders/items/delete|-|{\"key\":{\"pk\":{\"S\":\"w\"}},\"as_of_ms\":123}|400|-|0,0,0,-,-\nPOST|ro/items/put|-|{\"item\":{\"pk\":{\"S\":\"w\"},\"v\":{\"S\":\"x\"}}}|403|-|0,0,0,-,-\nPOST|orders/items/query|x-gamja-branch=other|{\"mode\":\"get\",\"pk\":\"k\"}|403|-|-\nPOST|orders/items/query|x-gamja-branch=absent|{\"mode\":\"get\",\"pk\":\"k\"}|404|-|0,1,0,-,-\nPOST|orders/items/put|x-gamja-branch=main,x-gamja-as-of=123|{\"item\":{\"pk\":{\"S\":\"k\"},\"v\":{\"S\":\"x\"}}}|400|-|0,0,0,-,-\nPOST|orders/items/query|x-gamja-branch=main,x-gamja-branch=main|{\"mode\":\"get\",\"pk\":\"k\"}|400|-|0,0,0,-,-\nGET||x-gamja-branch=main|-|200|-|0,0,0,-,-".lines() {
        let f: Vec<_> = row.split('|').collect();
        let url = format!("https://{}/console/api/user/tables{}{}", unode.http_addr(), if f[1].is_empty() { "" } else { "/" }, f[1]);
        let mut r = HttpRequest::new(f[0].parse().unwrap(), url).header("cookie", &format!("gamja_session={}", sess.cookie)).unwrap().header("origin", ORIGIN).unwrap().header("x-csrf-token", &sess.csrf_token).unwrap();
        for kv in f[2].split(',').filter(|s| *s != "-") { let (k, v) = kv.split_once('=').unwrap(); r.headers.append(http::header::HeaderName::from_bytes(k.as_bytes()).unwrap(), http::HeaderValue::from_str(v).unwrap()); }
        let before = calls.lock().unwrap().0;
        let resp = cli.send(if f[3] == "-" { r } else { r.header("content-type", "application/json").unwrap().body(f[3]) }).await.unwrap();
        let (st, txt) = (resp.status.as_u16(), resp.text().unwrap().to_owned());
        let (after, last) = { let s = calls.lock().unwrap(); (s.0, s.1.clone()) };
        let d = [after[0] - before[0], after[1] - before[1], after[2] - before[2]];
        assert_eq!(st, f[4].parse::<u16>().unwrap(), "{row}: {txt}");
        if st >= 400 { assert!(d[0] == 0 && !txt.contains("main-v") && !txt.contains("stage-v") && br.0.get_item(&get_k)?.item.unwrap()["v"] == AttributeValue::S("main-v".into()) && stage_t.get_item(&get_k)?.item.unwrap()["v"] == AttributeValue::S("stage-v".into()), "{row}: {txt}"); }
        if f[5] != "-" { assert_eq!(serde_json::from_str::<Value>(&txt).unwrap()["items"][0]["v"]["S"], f[5], "{row}"); }
        if f[6] != "-" {
            let e: Vec<_> = f[6].split(',').collect();
            assert_eq!(d, [e[0].parse::<usize>().unwrap(), e[1].parse().unwrap(), e[2].parse().unwrap()], "{row}");
            if d[0] == 1 { assert_eq!(last, Some(((e[3] != "-").then(|| e[3].to_owned()), (e[4] != "-").then(|| e[4].parse().unwrap()))), "{row}"); }
        }
    }
    let get_w: GetItemReq = serde_json::from_str(r#"{"table_id":7,"key":{"pk":{"String":"w"},"sk":null},"consistent_read":false,"projection_expr":null,"expr_attr_names":{}}"#).unwrap();
    assert!(br.0.get_item(&get_w)?.item.is_none() && stage_t.get_item(&get_w)?.item.is_none());
    seed_role(&aauth, "root", "adm", &trust, apol, true);
    let asess = idp.login(&aauth).await?;
    for row in "GET||-|200|1|/branches/1/branch_id=\"feat-2\"\nGET|?kind=bucket&target=%20b1%20|-|200|1|/branches/0/scope/target=\"b1\"\nGET|?kind=bucket&target=%20|-|400|0|-\nGET|?kind=bucket&target=|-|400|0|-\nGET|?kind=bucket|-|400|0|-\nGET|?target=b1|-|400|0|-\nGET|?kind=%20&target=b1|-|400|0|-\nGET|?kind=bad&target=b1|-|400|0|-\nPOST||{\"branch_id\":\"feat-2\",\"scope\":{\"kind\":\"bucket\",\"target\":\"b2\"},\"owner\":\"v1 https://evil root sub x\"}|200|1|/owner=@OWNER\nPOST||{\"branch_id\":\"main\",\"scope\":{\"kind\":\"bucket\",\"target\":\"b2\"}}|400|0|-\nGET|/diff?source=feat-1&cursor=c1&limit=2|-|200|1|/target_branch=\"main\"\nGET|/diff?source=feat-1&limit=0|-|400|0|-\nGET|/diff|-|400|0|-\nPOST|/diff|{\"source_branch\":\"feat-1\",\"target_branch\":\"main\",\"cursor\":\"c1\",\"limit\":2}|200|1|/next_cursor=\"nc\"\nPOST|/diff|{\"source_branch\":\"feat-1\",\"target_branch\":\"main\",\"cursor\":\"bad-reply\"}|503|1|-\nPOST|/merge|{\"source_branch\":\"feat-1\",\"target_branch\":\"main\",\"merge_id\":\"m1\"}|200|1|/merge_id=\"m1\"\nPOST|/merge|{\"source_branch\":\"feat-1\",\"target_branch\":\"feat-2\"}|400|0|-\nPOST|/delete|{\"branch_id\":\"feat-1\"}|200|1|/branch_id=\"feat-1\"\nPOST|/delete|{\"branch_id\":\"main\"}|400|0|-\nGET|/resolve-as-of|-|200|1|/generation=1\nGET|/resolve-as-of?ts_ms=9|-|200|1|/generation=1009\nGET|/resolve-as-of?generation=7|-|200|1|/generation=2007\nGET|/resolve-as-of?ts_ms=9&generation=bad|-|400|0|-\nGET|/resolve-as-of?ts_ms=9&generation=7|-|400|0|-\nGET|/resolve-as-of?ts_ms=|-|400|0|-\nGET|/resolve-as-of?generation=|-|400|0|-\nGET|/resolve-as-of?ts_ms=&generation=7|-|400|0|-\nGET|/resolve-as-of?ts_ms=%20|-|400|0|-\nPOST|/resolve-as-of|-|200|1|/generation=1\nPOST|/resolve-as-of|{}|200|1|/generation=1\nPOST|/resolve-as-of|{\"as_of\":{\"kind\":\"latest\"}}|200|1|/generation=1\nPOST|/resolve-as-of|{\"as_of\":{\"kind\":\"timestamp_ms\",\"value\":9}}|200|1|/generation=1009\nPOST|/resolve-as-of|{\"as_of\":{\"kind\":\"generation\",\"value\":7}}|200|1|/generation=2007\nPOST|/resolve-as-of|{\"ts_ms\":9}|200|1|/generation=1009\nPOST|/resolve-as-of|{\"generation\":7}|200|1|/generation=2007\nPOST|/resolve-as-of|{\"ts_ms\":9,\"generation\":7}|400|0|-\nPOST|/resolve-as-of|{\"as_of\":{\"kind\":\"latest\"},\"ts_ms\":9}|400|0|-\nPOST|/resolve-as-of|{\"as_of\":{\"kind\":\"latest\"},\"generation\":7}|400|0|-\nPOST|/resolve-as-of|{\"as_of\":{\"kind\":\"latest\"},\"ts_ms\":9,\"generation\":7}|400|0|-\nPOST|/resolve-as-of|{\"as_of\":{\"kind\":\"bad\"}}|400|0|-\nPOST|/resolve-as-of|   |400|0|-\nTEL||-|200|1|/window=\"1m\"\nTEL|?window=1m|-|200|1|/window=\"1m\"\nTEL|?window=5m|-|200|1|/window=\"5m\"\nTEL|?window=1h|-|200|1|/window=\"1h\"\nTEL|?window=1d|-|400|0|-\nTEL|?window=|-|400|0|-\nTEL|?window=%20|-|400|0|-".lines() {
        let f: Vec<_> = row.split('|').collect();
        let (is_tel, base) = (f[0] == "TEL", if f[0] == "TEL" { "ops/telemetry" } else { "admin/branches" });
        let r = HttpRequest::new((if is_tel { "GET" } else { f[0] }).parse().unwrap(), format!("https://{}/console/api/{base}{}", anode.http_addr(), f[1])).header("cookie", &format!("gamja_session={}", asess.cookie)).unwrap().header("origin", ORIGIN).unwrap().header("x-csrf-token", &asess.csrf_token).unwrap();
        let (before, tb) = (calls.lock().unwrap().0, tel_seen.lock().unwrap().len());
        let resp = cli.send(if f[2] == "-" { r } else { r.header("content-type", "application/json").unwrap().body(f[2]) }).await.unwrap();
        let (st, txt) = (resp.status.as_u16(), resp.text().unwrap().to_owned());
        let (after, seen) = (calls.lock().unwrap().0, tel_seen.lock().unwrap());
        let n = if is_tel { seen.len() - tb } else { after[1] + after[2] - before[1] - before[2] };
        assert_eq!((st, n), (f[3].parse().unwrap(), f[4].parse().unwrap()), "{row}: {txt}");
        if f[1].starts_with("?kind=") && st == 400 { assert!(!txt.contains("feat-1") && !txt.contains("feat-2"), "{row}: {txt}"); }
        if f[1] == "?kind=bucket&target=%20b1%20" { assert!(!txt.contains("feat-2"), "{row}: {txt}"); }
        if let Some((ptr, v)) = f[5].split_once('=') { assert_eq!(serde_json::from_str::<Value>(&txt).unwrap().pointer(ptr), Some(&if v == "@OWNER" { json!(owner) } else { serde_json::from_str(v).unwrap() }), "{row}: {txt}"); if is_tel { assert_eq!(json!(seen.last().unwrap().as_str()), serde_json::from_str::<Value>(v).unwrap()); } }
    }
    for row in "GET|events/outbox|-|200|1|0,50|e1\nGET|events/outbox?since_seq=1&limit=2|-|200|1|1,2|e2\nGET|events/outbox?since_seq=1&limit=0|-|200|1|1,1|e2\nGET|events/outbox?since_seq=bad&limit=bad|-|400|0|-|-\nGET|events/outbox?since_seq=|-|400|0|-|-\nGET|events/outbox?since_seq=-1|-|400|0|-|-\nGET|events/outbox?since_seq=+1|-|400|0|-|-\nGET|events/outbox?since_seq=18446744073709551616|-|400|0|-|-\nGET|events/outbox?limit=|-|400|0|-|-\nGET|events/outbox?limit=bad|-|400|0|-|-\nGET|events/outbox?limit=-1|-|400|0|-|-\nGET|events/outbox?limit=+1|-|400|0|-|-\nGET|events/outbox?limit=18446744073709551616|-|400|0|-|-\nGET|events/outbox?since_seq=1&since_seq=2|-|400|0|-|-\nGET|events/stream?once=1|-|200|1|0,64|id: 1\n\nGET|events/stream?once=true&since_seq=1|-|200|1|1,64|id: 2\n\nGET|events/stream?once=1&since_seq=1&limit=bad|-|200|1|1,64|id: 2\n\nGET|events/stream?once=1&since_seq=1|2|200|1|2,64|: connected\n\nGET|events/stream?once=1&since_seq=3|2|200|1|3,64|: connected\n\nGET|events/stream?once=1&since_seq=1| 2 |200|1|2,64|: connected\n\nGET|events/stream?once=1&since_seq=bad|-|400|0|-|-\nGET|events/stream?once=1&since_seq=-1|-|400|0|-|-\nGET|events/stream?once=1&since_seq=|-|400|0|-|-\nGET|events/stream?once=1&since_seq=18446744073709551616|-|400|0|-|-\nGET|events/stream?once=1&since_seq=1|bad|400|0|-|-\nGET|events/stream?once=1&since_seq=1||400|0|-|-\nGET|events/stream?once=1&since_seq=1|-1|400|0|-|-\nGET|events/stream?once=1&since_seq=1|18446744073709551616|400|0|-|-\nGET|events/stream?once=1&since_seq=1|dup|400|0|-|-".replace("\n\n", "\n").lines() {
        let f: Vec<_> = row.split('|').collect();
        let mut r = HttpRequest::get(format!("https://{}/console/api/{}", anode.http_addr(), f[1])).header("cookie", &format!("gamja_session={}", asess.cookie)).unwrap();
        if f[2] == "dup" { for v in ["1", "2"] { r.headers.append("last-event-id", http::HeaderValue::from_str(v).unwrap()); } } else if f[2] != "-" { r = r.header("last-event-id", f[2]).unwrap(); }
        let ob = outbox_seen.lock().unwrap().len();
        let resp = cli.send(r).await.unwrap();
        let (st, txt, seen) = (resp.status.as_u16(), resp.text().unwrap().to_owned(), outbox_seen.lock().unwrap());
        assert_eq!((st, seen.len() - ob), (f[3].parse().unwrap(), f[4].parse().unwrap()), "{row}: {txt} seen={:?}", &seen[ob..]);
        if let Some((s, l)) = f[5].split_once(',') { assert_eq!(seen.last(), Some(&(s.parse().unwrap(), l.parse().unwrap())), "{row}"); }
        if f[6] != "-" { assert!(txt.contains(f[6]), "{row}: {txt}"); }
    }
    anode.shutdown().await?;
    unode.shutdown().await?;
    ctrl.shutdown()?;
    ag.shutdown()?;
    idp.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn static_assets_negotiate_and_revalidate_the_selected_bytes() -> Result<()> {
    let h = super::common::DirectHarness::start("pw-static-assets-123", None, None, None).await?;
    let anon = super::common::Session::anon();
    let send = async |method: &str, url: &str, accept: &str, tags: &str| {
        let mut request = HttpRequest::new(method.parse().unwrap(), url);
        for (name, value) in [("accept-encoding", accept), ("if-none-match", tags)] {
            if value != "-" {
                request = request.header(name, value).unwrap();
            }
        }
        anon.send(request).await.unwrap()
    };
    let header = |r: &HttpResponse, name: &str| {
        let value = r.headers.get(name).map(|v| v.to_str().unwrap());
        value.unwrap_or("-").to_owned()
    };
    let user = format!("https://{}", h.node.user.http_addr());
    for (origin, mount, api) in [
        (&user, "/console/user/", "/console/api/user/catalog"),
        (&h.origin, "/console/", "/console/api/snapshot"),
    ] {
        let root = format!("{origin}{mount}");
        for file in ["assets/console.js", "assets/console.css", ""] {
            let url = &format!("{root}{file}");
            let identity = send("GET", url, "-", "-").await;
            let gzip = send("GET", url, "gzip", "-").await;
            let (id, gz) = (&header(&identity, "etag"), &header(&gzip, "etag"));
            assert!(
                id.starts_with('"') && gz.starts_with('"') && id != gz,
                "{url}"
            );
            // A gzip member ends with the length of its decoded bytes.
            let decoded = (identity.body.len() as u32).to_le_bytes();
            assert!(gzip.body.ends_with(&decoded), "{url}");
            for (accept, tags, status, coding) in [
                ("-", "-", 200, "-"),
                ("GZIP; q=0.8, br", "-", 200, "gzip"),
                ("*", "-", 200, "gzip"),
                ("identity;q=0, gzip;q=0.1", "-", 200, "gzip"),
                ("gzip;q=0, *", "-", 200, "-"),
                ("gzip;q=0.5, identity", "-", 200, "-"),
                ("gzip;q=2", "-", 200, "-"),
                ("identity;q=0", "-", 406, "-"),
                ("*;q=0", "*", 406, "-"),
                ("-", id, 304, "-"),
                ("gzip", &format!("\"a\", W/{gz}"), 304, "-"),
                ("gzip", "*", 304, "-"),
                ("gzip", id, 200, "gzip"),
                ("-", gz, 200, "-"),
            ] {
                for method in ["GET", "HEAD"] {
                    let case = format!("{method} {url} {accept} {tags}");
                    let r = send(method, url, accept, tags).await;
                    assert_eq!(r.status.as_u16(), status, "{case}");
                    assert_eq!(header(&r, "content-encoding"), coding, "{case}");
                    assert_eq!(header(&r, "vary"), "accept-encoding", "{case}");
                    assert_eq!(header(&r, "cache-control"), "no-cache", "{case}");
                    assert_ne!(header(&r, "content-security-policy"), "-", "{case}");
                    let full = if coding == "gzip" { &gzip } else { &identity };
                    if status == 200 {
                        for name in ["etag", "content-type", "content-length"] {
                            assert_eq!(header(&r, name), header(full, name), "{case}");
                        }
                    }
                    let sent = status == 200 && method == "GET";
                    assert!(r.body == if sent { &full.body[..] } else { &[] }, "{case}");
                }
            }
        }
        for (url, status) in [
            (format!("{root}a/missing"), 404),
            (format!("{root}assets/no.js"), 404),
            (format!("{origin}{api}"), 401),
        ] {
            let r = send("GET", &url, "gzip", "*").await;
            assert_eq!(r.status.as_u16(), status, "{url}");
        }
    }
    h.shutdown().await
}
