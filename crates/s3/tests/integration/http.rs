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
    table::{
        AttributeValue, BatchGetReq, BatchGetResp, GetItemReq, GetItemResp, PlatformTableClient,
        QueryReq, QueryResp, TablePort, TransactWriteAction, TransactWriteReq,
    },
    test_support::MemTable,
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

type ObjectMap = BTreeMap<(u64, String), (ObjectInfo, Vec<u8>)>;
type PublicationMap = BTreeMap<(u64, [u8; 32]), (ChunkId, ObjectInfo)>;

#[derive(Default)]
struct MemoryStore {
    objects: Mutex<ObjectMap>,
    history: Mutex<BTreeMap<(u64, u128), Vec<u8>>>,
    publications: Mutex<PublicationMap>,
    next: AtomicU64,
    buffered_puts: AtomicU64,
    put_gate: Mutex<Option<Arc<PutGate>>>,
}

impl ObjectService for MemoryStore {
    fn publication(&self) -> Option<&dyn ObjectPublication> {
        Some(self)
    }
    fn head_object(&self, ds: DatasetId, k: &str) -> Result<ObjectInfo> {
        let g = self.objects.lock().unwrap();
        g.get(&(ds.0, k.into()))
            .map(|(o, _)| o.clone())
            .ok_or(Error::NotFound)
    }
    fn put_object(
        &self,
        ds: DatasetId,
        k: &str,
        r: &mut dyn Read,
        c: ObjectCondition,
        meta: &[u8],
    ) -> Result<model::PutOutcome> {
        if let Some(g) = self.put_gate.lock().unwrap().clone() {
            g.calls.fetch_add(1, Ordering::Relaxed);
            g.started.store(true, Ordering::Release);
            let mut rel = g.released.lock().unwrap();
            while !*rel {
                rel = g.changed.wait(rel).unwrap();
            }
        }
        let mut bytes = Vec::new();
        r.read_to_end(&mut bytes)?;
        let mut objs = self.objects.lock().unwrap();
        let prev = objs.get(&(ds.0, k.into())).map(|(o, _)| o);
        if !matches_cond(c, prev) {
            return Err(Error::Conflict("version".into()));
        }
        let generation = prev.map_or(0, |o| o.generation) + 1;
        let op = OperationId(self.next.fetch_add(1, Ordering::Relaxed) as u128 + 1);
        let receipt = PreparedReceipt {
            dataset_id: ds,
            operation_id: op,
            content_hash: ChunkId::from_bytes(&bytes),
            logical_bytes: bytes.len() as u64,
        };
        let co = CommittedObject {
            dataset_id: ds,
            key: k.into(),
            generation,
            receipt,
        };
        let mut obj = ObjectInfo::from_blob(co, meta.to_vec())?;
        obj.modified_unix_seconds = Some(now_secs());
        self.history
            .lock()
            .unwrap()
            .insert((ds.0, op.0), bytes.clone());
        objs.insert((ds.0, k.into()), (obj.clone(), bytes));
        Ok(model::PutOutcome::Committed {
            stored_bytes: obj.size,
            info: obj,
        })
    }
    fn put_object_bytes(
        &self,
        ds: DatasetId,
        k: &str,
        mut b: &[u8],
        c: ObjectCondition,
        m: &[u8],
    ) -> Result<model::PutOutcome> {
        self.buffered_puts.fetch_add(1, Ordering::Relaxed);
        self.put_object(ds, k, &mut b, c, m)
    }
    fn get_range(&self, o: &ObjectInfo, off: u64, len: u64, out: &mut dyn Write) -> Result<()> {
        let ObjectReference::Blob(r) = &o.reference else {
            return Err(Error::InvalidArgument("ref".into()));
        };
        let hist = self.history.lock().unwrap();
        let data = hist
            .get(&(o.dataset_id.0, r.operation_id.0))
            .ok_or(Error::NotFound)?;
        let end = off
            .checked_add(len)
            .ok_or(Error::InvalidArgument("range".into()))?;
        let sl = data
            .get(off as usize..end as usize)
            .ok_or(Error::InvalidArgument("range".into()))?;
        out.write_all(sl)?;
        Ok(())
    }
    fn delete_object(&self, ds: DatasetId, k: &str, c: ObjectCondition) -> Result<()> {
        let mut objs = self.objects.lock().unwrap();
        if !matches_cond(c, objs.get(&(ds.0, k.into())).map(|(o, _)| o)) {
            return Err(Error::Conflict("version".into()));
        }
        objs.remove(&(ds.0, k.into()));
        Ok(())
    }
    fn list_objects(
        &self,
        ds: DatasetId,
        p: &str,
        a: Option<&str>,
        l: usize,
    ) -> Result<ObjectPage> {
        let objs = self.objects.lock().unwrap();
        let mut found: Vec<_> = objs
            .iter()
            .filter(|((id, k), _)| {
                *id == ds.0 && k.starts_with(p) && a.is_none_or(|x| k.as_str() > x)
            })
            .map(|(_, (o, _))| o.clone())
            .take(l + 1)
            .collect();
        let more = found.len() > l;
        found.truncate(l);
        let next_cursor = more.then(|| found.last().map(|o| o.key.clone())).flatten();
        Ok(ObjectPage {
            objects: found,
            next_cursor,
        })
    }
    fn rename_object(&self, ds: DatasetId, s: &str, d: &str) -> Result<()> {
        let mut objs = self.objects.lock().unwrap();
        let (mut o, b) = objs.remove(&(ds.0, s.into())).ok_or(Error::NotFound)?;
        o.key = d.into();
        objs.insert((ds.0, d.into()), (o, b));
        Ok(())
    }
}

impl ObjectPublication for MemoryStore {
    fn lookup_publication(&self, req: &PublicationRequest) -> Result<Option<ObjectInfo>> {
        let pubs = self.publications.lock().unwrap();
        let Some((sig, info)) = pubs.get(&(req.dataset_id.0, req.request_id.0)) else {
            return Ok(None);
        };
        if *sig != req.signature {
            return Err(Error::Conflict("publication signature mismatch".into()));
        }
        Ok(Some(info.clone()))
    }

    fn put_object_once(
        &self,
        req: &PublicationRequest,
        input: &mut dyn Read,
    ) -> Result<model::PutOutcome> {
        if let Some(info) = self.lookup_publication(req)? {
            return Ok(model::PutOutcome::Replayed { info });
        }
        let info = self.put_object(
            req.dataset_id,
            &req.key,
            input,
            req.condition,
            &req.application_metadata,
        )?;
        self.publications.lock().unwrap().insert(
            (req.dataset_id.0, req.request_id.0),
            (req.signature, info.info().clone()),
        );
        Ok(info)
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
    inner: MemTable,
}
impl contracts::test_support::TestTablePort for CountingTable {
    fn delegate(&self) -> Option<&dyn contracts::table::TablePort> {
        Some(&self.inner)
    }
    fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.inner.get_item(req)
    }
    fn query(&self, req: &QueryReq) -> Result<QueryResp> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.inner.query(req)
    }
    fn batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.inner.batch_get(req)
    }
}
impl TablePort for CountingTable {
    contracts::test_support::impl_table_port!();
    fn batch_get_snapshot(
        &self,
        entry: &contracts::table::BatchGetTableKeys,
    ) -> Result<BatchGetResp> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        let response = self.inner.batch_get_snapshot(entry)?;
        if response
            .tables
            .iter()
            .flat_map(|table| &table.items)
            .any(|row| {
                matches!(row.get("val"), Some(AttributeValue::B(raw))
                if serde_json::from_slice::<auth::authz::ResourcePolicyRecord>(raw).is_ok())
            })
        {
            let pause = self.policy_pause.lock().unwrap().take();
            if let Some(pause) = pause {
                pause.started.send(()).unwrap();
                pause.resume.recv().unwrap();
            }
        }
        Ok(response)
    }
}

contracts::delegate_table_metadata!(CountingTable, inner);

fn memory_persistent_state() -> PersistentState {
    PersistentState {
        tables: mem_tables(),
        parts: Arc::new(MemoryStore::default()),
    }
}

fn now_secs() -> u64 {
    model::time::now_secs()
}

fn matches_cond(c: ObjectCondition, prev: Option<&ObjectInfo>) -> bool {
    match c {
        ObjectCondition::Any => true,
        ObjectCondition::Missing => prev.is_none(),
        ObjectCondition::Version(v) => prev.is_some_and(|o| o.version == v),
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
    let store = Arc::new(MemoryStore::default());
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
