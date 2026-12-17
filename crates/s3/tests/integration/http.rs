#![allow(clippy::unwrap_used, clippy::expect_used)]
#![allow(clippy::disallowed_types)]
#[path = "http/admission.rs"]
mod admission;
#[path = "http/authentication.rs"]
mod authentication;
#[path = "http/batch_delete.rs"]
mod batch_delete;
#[path = "http/deadline_h2.rs"]
mod deadline_h2;
#[path = "http/function_notifications.rs"]
mod function_notifications;
#[path = "http/preflight.rs"]
mod preflight;
#[path = "http/upload_part_copy.rs"]
mod upload_part_copy;

use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::SocketAddr,
    path::Path,
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use contracts::{
    ObjectPublication, ObjectService,
    table::{AttributeValue, PlatformTableClient, TransactWriteAction, TransactWriteReq},
    test_support::{MemObjects, MemTable},
};
use http_body_util::{BodyExt, Full};
use md5::{Digest, Md5};
use model::*;
use s3::{Config, PersistentState};
use sha2::Sha256;

#[derive(Default)]
struct PutGate {
    started: AtomicBool,
    released: Mutex<bool>,
    changed: Condvar,
    calls: AtomicU64,
}

/// Thin fault/observation wrapper over `contracts::test_support::MemObjects` retaining only
/// `put_gate`, `buffered_puts`, and committed `puts` counters.
#[derive(Default)]
struct ObservedObjects {
    inner: MemObjects,
    puts: AtomicU64,
    buffered_puts: AtomicU64,
    put_gate: Mutex<Option<Arc<PutGate>>>,
}

impl ObservedObjects {
    fn wait_put_gate(&self) {
        if let Some(g) = self.put_gate.lock().unwrap().clone() {
            g.calls.fetch_add(1, Ordering::Relaxed);
            g.started.store(true, Ordering::Release);
            let mut rel = g.released.lock().unwrap();
            while !*rel {
                rel = g.changed.wait(rel).unwrap();
            }
        }
    }
}

impl ObjectService for ObservedObjects {
    contracts::delegate_object_service!(self => always_self; publication);
    contracts::delegate_object_service!(self => self.inner;
        cloning, head_object, get_range, delete_object, list_objects, rename_object);

    fn put_object(
        &self,
        ds: DatasetId,
        k: &str,
        r: &mut dyn Read,
        c: ObjectCondition,
        meta: &[u8],
    ) -> Result<model::PutOutcome> {
        self.wait_put_gate();
        let out = self.inner.put_object(ds, k, r, c, meta)?;
        self.puts.fetch_add(1, Ordering::Relaxed);
        Ok(out)
    }

    fn put_object_bytes(
        &self,
        ds: DatasetId,
        k: &str,
        b: &[u8],
        c: ObjectCondition,
        m: &[u8],
    ) -> Result<model::PutOutcome> {
        self.buffered_puts.fetch_add(1, Ordering::Relaxed);
        self.wait_put_gate();
        let out = self.inner.put_object_bytes(ds, k, b, c, m)?;
        self.puts.fetch_add(1, Ordering::Relaxed);
        Ok(out)
    }
}

impl ObjectPublication for ObservedObjects {
    fn lookup_publication(&self, req: &PublicationRequest) -> Result<Option<ObjectInfo>> {
        self.inner.lookup_publication(req)
    }

    fn put_object_once(
        &self,
        req: &PublicationRequest,
        input: &mut dyn Read,
    ) -> Result<model::PutOutcome> {
        if let Some(info) = self.inner.lookup_publication(req)? {
            return Ok(model::PutOutcome::Replayed { info });
        }
        self.wait_put_gate();
        let out = self.inner.put_object_once(req, input)?;
        self.puts.fetch_add(1, Ordering::Relaxed);
        Ok(out)
    }
}

fn mem_tables() -> PlatformTableClient {
    PlatformTableClient::from_unified(Arc::new(MemTable::new()))
}

struct ReadPause {
    started: tokio::sync::oneshot::Sender<()>,
    resume: std::sync::mpsc::Receiver<()>,
}

struct CountingTable {
    policy_pause: Mutex<Option<ReadPause>>,
    reads: AtomicU64,
    inner: Arc<MemTable>,
}

impl CountingTable {
    fn into_client(self: &Arc<Self>) -> PlatformTableClient {
        let s_get = Arc::clone(self);
        let s_q = Arc::clone(self);
        let s_bg = Arc::clone(self);
        let s_snap = Arc::clone(self);
        contracts::test_support::HookedTable::new(self.inner.clone())
            .on_get(move |port, req| {
                s_get.reads.fetch_add(1, Ordering::SeqCst);
                port.get_item(req)
            })
            .on_query(move |port, req| {
                s_q.reads.fetch_add(1, Ordering::SeqCst);
                port.query(req)
            })
            .on_batch_get(move |port, req| {
                s_bg.reads.fetch_add(1, Ordering::SeqCst);
                port.batch_get(req)
            })
            .on_batch_get_snapshot(move |port, entry| {
                s_snap.reads.fetch_add(1, Ordering::SeqCst);
                let response = port.batch_get_snapshot(entry)?;
                if response
                    .tables
                    .iter()
                    .flat_map(|table| &table.items)
                    .any(|row| {
                        matches!(row.get("val"), Some(AttributeValue::B(raw))
                        if serde_json::from_slice::<auth::authz::ResourcePolicyRecord>(raw).is_ok())
                    })
                {
                    let pause = s_snap.policy_pause.lock().unwrap().take();
                    if let Some(pause) = pause {
                        pause.started.send(()).unwrap();
                        pause.resume.recv().unwrap();
                    }
                }
                Ok(response)
            })
            .platform_client(Arc::clone(&self.inner))
    }
}

fn memory_persistent_state() -> PersistentState {
    PersistentState {
        tables: mem_tables(),
        parts: Arc::new(MemObjects::new()),
    }
}

use s3::test_support::http::*;
async fn wait_for(dur: Duration, mut pred: impl FnMut() -> bool) {
    let dl = tokio::time::Instant::now() + dur;
    while !pred() {
        assert!(tokio::time::Instant::now() < dl);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signed_http_objects_iam_policy_crc64_and_multipart_abort() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(MemObjects::new());
    let authz_tables = mem_tables();
    let authz_store =
        Arc::new(auth::authz::AuthzStore::new(authz_tables.clone(), Default::default()).unwrap());
    let json = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:*","Resource":["arn:aws:s3:::test-bucket","arn:aws:s3:::test-bucket/*"]},{"Effect":"Deny","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::test-bucket/private/*"}]}"#;
    authz_store
        .record_bucket_owner("test-bucket", "root", "1:1")
        .unwrap();
    authz_store
        .put_resource_policy(
            &auth::authz::ActorAuthority::root(),
            auth::authz::UpsertResourcePolicyInput {
                bucket: "test-bucket".into(),
                authoring_namespace: "root".into(),
                policy_json: json.into(),
            },
        )
        .unwrap();
    let authorizer = Arc::new(auth::authz::Authorizer::new(
        authz_store,
        Arc::new(contracts::QuarantineSet::default()),
        Arc::new(auth::authz::DenialEmitter::new(
            Duration::from_secs(60),
            None,
        )),
        120_000,
        4096,
    ));
    let principal = http_principal();
    let provider = Arc::new(HttpAuthzProvider {
        authorizer: Arc::clone(&authorizer),
        principal,
    });
    let srv = Running::start_cfg(store, dir.path(), |c| {
        c.security.authorizer = Some(gateway_kit::security::GatewayAuthorizer::for_test(
            authorizer,
            authz_tables,
        ));
        c.security.credential_provider = Some(provider);
    })
    .await;

    for (p, sec) in [
        ("/test-bucket/key", None),
        ("/test-bucket/key", Some("wrong")),
        ("/other-bucket/key", Some(SECRET)),
    ] {
        assert_eq!(
            request(srv.address, "GET", p, vec![], &[], sec)
                .await
                .status,
            403
        );
    }
    let cp_priv = [("x-amz-copy-source", "/test-bucket/private/secret")];
    for (m, p, b, h, want) in [
        (
            "PUT",
            "/test-bucket/private/secret",
            b"secret".as_slice(),
            &[][..],
            200,
        ),
        ("GET", "/test-bucket/private/secret", b"", &[], 403),
        ("HEAD", "/test-bucket/private/secret", b"", &[], 403),
        ("PUT", "/test-bucket/public-copy", b"", &cp_priv[..], 403),
    ] {
        assert_eq!(srv.st(m, p, b, h).await, want, "{m} {p}");
    }

    let h = [
        ("content-type", "text/plain"),
        ("x-amz-meta-origin", "integration"),
    ];
    let put = srv
        .call("PUT", "/test-bucket/key", b"hello world", &h)
        .await;
    assert_eq!(put.status, 200);
    let etag = put.etag();
    assert_eq!(
        etag,
        format!("\"{}\"", model::hex::encode(&Md5::digest(b"hello world")))
    );
    let hd = srv.req("HEAD", "/test-bucket/key").await;
    assert!(hd.status == 200 && hd.hdr("content-length") == "11");
    assert_eq!(hd.hdr("x-amz-meta-origin"), "integration");
    let rg = srv
        .call("GET", "/test-bucket/key", &[], &[("range", "bytes=6-10")])
        .await;
    assert!(rg.status == 206 && rg.body == b"world" && rg.hdr("content-range") == "bytes 6-10/11");

    let inm = [("if-none-match", etag.as_str())];
    let cp = [("x-amz-copy-source", "/test-bucket/key")];
    let bad_md5 = [("content-md5", "AAAAAAAAAAAAAAAAAAAAAA==")];
    for (m, p, b, h, want) in [
        ("GET", "/test-bucket/key", b"".as_slice(), &inm[..], 304),
        (
            "PUT",
            "/test-bucket/key",
            b"new",
            &[("if-none-match", "*")][..],
            412,
        ),
        ("PUT", "/test-bucket/bad", b"bad", &bad_md5[..], 400),
        ("HEAD", "/test-bucket/bad", b"", &[], 404),
        ("PUT", "/test-bucket/copy", b"", &cp[..], 200),
    ] {
        assert_eq!(srv.st(m, p, b, h).await, want, "{m} {p}");
    }
    assert_eq!(srv.get("/test-bucket/copy").await.body, b"hello world");
    for _ in 0..2 {
        assert_eq!(srv.del("/test-bucket/key").await, 204);
    }
    for k in ["a/one", "a/two", "b", "c"] {
        assert_eq!(srv.put(&format!("/test-bucket/{k}"), &[1]).await, 200);
    }
    let list = srv
        .get("/test-bucket?list-type=2&delimiter=%2F&max-keys=1")
        .await;
    assert!(list.status == 200 && list.text().contains("<Prefix>a/</Prefix>"));
    let tok = list.tag("NextContinuationToken");
    let nu = format!("/test-bucket?list-type=2&delimiter=%2F&max-keys=1&continuation-token={tok}");
    let next = srv.get(&nu).await;
    assert!(next.status == 200 && next.text().contains("<Key>b</Key>"));

    let data = b"checksum payload";
    let ck = crc64nvme(data);
    let ckh = [(contracts::headers::amz::CHECKSUM_CRC64NVME, ck.as_str())];
    let cput = srv.call("PUT", "/test-bucket/ck", data, &ckh).await;
    assert!(cput.status == 200 && cput.hdr(contracts::headers::amz::CHECKSUM_CRC64NVME) == ck);
    let ckm = [(contracts::headers::amz::CHECKSUM_MODE, "ENABLED")];
    let chead = srv.call("HEAD", "/test-bucket/ck", &[], &ckm).await;
    assert!(chead.status == 200 && chead.hdr(contracts::headers::amz::CHECKSUM_CRC64NVME) == ck);
    let bad = [(contracts::headers::amz::CHECKSUM_CRC64NVME, "AAAAAAAAAAA=")];
    assert_eq!(srv.st("PUT", "/test-bucket/bad-ck", data, &bad).await, 400);

    let aid = srv.init_mpu("abort", &[]).await;
    assert_eq!(
        srv.del(&format!("/test-bucket/abort?uploadId={aid}")).await,
        204
    );
    assert_eq!(
        srv.get(&format!("/test-bucket/abort?uploadId={aid}"))
            .await
            .status,
        404
    );
    srv.stop().await;
}

fn http_principal() -> contracts::authz::Principal {
    contracts::authz::Principal::authenticated(contracts::authz::AuthenticatedPrincipalSpec {
        kind: contracts::authz::PrincipalKind::RoleSession,
        arn: "arn:aws:sts::000000000000:assumed-role/test-role/http".into(),
        namespace: "root".into(),
        userid: "u1".into(),
        role_name: Some("test-role".into()),
        role_session_name: Some("http".into()),
        source_identity: None,
        issuer: None,
        sub: None,
        aud: Vec::new(),
        tags: BTreeMap::new(),
        transitive_tag_keys: Vec::new(),
        claims: BTreeMap::new(),
        auth_method: contracts::authz::AuthMethod::SigV4,
        expires_at: None,
        revocation_epoch: None,
        scim_active: true,
        access_key_id: Some(ACCESS.into()),
        service_account_id: None,
        peer_node_id: None,
    })
    .unwrap()
}
struct HttpAuthzProvider {
    authorizer: Arc<auth::authz::Authorizer>,
    principal: contracts::authz::Principal,
}
#[async_trait::async_trait]
impl s3::CredentialProvider for HttpAuthzProvider {
    async fn lookup(&self, access_key: &str) -> Result<Option<s3::SigningCredential>> {
        Ok((access_key == ACCESS).then(|| s3::SigningCredential {
            secret_key: SECRET.into(),
            session_token: None,
            expires_at: None,
            principal: "user:test-access".into(),
        }))
    }
    async fn authorize(
        &self,
        access_key: &str,
        session_token: Option<&str>,
        action: &str,
        resource: &str,
    ) -> Result<bool> {
        let ctx = s3::S3AuthContext::new(action, resource);
        self.authorize_context(access_key, session_token, &ctx)
            .await
    }
    async fn authorize_context(
        &self,
        access_key: &str,
        _session_token: Option<&str>,
        ctx: &s3::S3AuthContext<'_>,
    ) -> Result<bool> {
        if access_key != ACCESS {
            return Ok(false);
        }
        ctx.with_authz_request(None, |req| self.authorizer.authorize(&self.principal, &req))
            .map(|d| d.is_allow())
    }
}

#[path = "http/policy_incarnation.rs"]
mod policy_incarnation;
