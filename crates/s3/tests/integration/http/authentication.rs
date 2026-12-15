#![allow(clippy::disallowed_types)]
use super::*;

const TOKEN: &str = "issued+/=session-token";
const RENEWED: &str = "renewed-access";
const RENEWED_SECRET: &str = "renewed-secret";
const RENEWED_TOKEN: &str = "renewed-token";

#[derive(Default)]
struct Provider {
    expired: AtomicBool,
    revoked: AtomicBool,
    denied: Mutex<Option<String>>,
}

#[async_trait::async_trait]
impl s3::CredentialProvider for Provider {
    async fn lookup(&self, access: &str) -> Result<Option<s3::SigningCredential>> {
        if self.revoked.load(Ordering::SeqCst) {
            return Ok(None);
        }
        let (sk, tok) = match access {
            ACCESS => (SECRET, TOKEN),
            RENEWED => (RENEWED_SECRET, RENEWED_TOKEN),
            _ => return Ok(None),
        };
        let exp = if self.expired.load(Ordering::SeqCst) {
            1
        } else {
            now_secs() + 60
        };
        Ok(Some(s3::SigningCredential {
            secret_key: sk.into(),
            session_token: Some(tok.into()),
            expires_at: Some(exp),
            principal: "oidc:stable-test-principal".into(),
        }))
    }
    async fn authorize(&self, ak: &str, tok: Option<&str>, act: &str, res: &str) -> Result<bool> {
        let want = match ak {
            ACCESS => TOKEN,
            RENEWED => RENEWED_TOKEN,
            _ => return Ok(false),
        };
        if tok != Some(want)
            || self.revoked.load(Ordering::SeqCst)
            || self.expired.load(Ordering::SeqCst)
            || self.denied.lock().unwrap().as_deref() == Some(act)
        {
            return Ok(false);
        }
        let s3 = contracts::authz::parse_s3_arn(res).ok();
        let in_b = s3.as_ref().is_some_and(|s3| s3.bucket == "test-bucket");
        let priv_get = act == "s3:GetObject"
            && s3
                .as_ref()
                .and_then(|s3| s3.key.as_deref())
                .is_some_and(|k| k.starts_with("private/"));
        Ok((act == "s3:ListAllMyBuckets" && res == "*") || (in_b && !priv_get))
    }
}

async fn start(
    store: Arc<dyn ObjectService>,
    _path: &Path,
    prov: Arc<Provider>,
    pers: PersistentState,
) -> Running {
    let mut cfg = Config::new(
        pers,
        StaticDirectory::new([
            ("test-bucket", DatasetId(1)),
            ("hidden-bucket", DatasetId(2)),
        ]),
    );
    cfg.security.credential_provider = Some(prov);
    (cfg.limits.max_object_bytes, cfg.limits.max_spool_bytes) = (8 << 20, 64 << 20);
    cfg.limits.request_timeout = Duration::from_secs(10);
    Running::serve_config(store, cfg).await
}

fn presigned(addr: SocketAddr, token: Option<&str>) -> String {
    let pct = |v: &str| -> String {
        v.bytes()
            .map(|b| {
                if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
                    (b as char).to_string()
                } else {
                    format!("%{b:02X}")
                }
            })
            .collect()
    };
    let date = amz_timestamp();
    let scope = format!("{}/us-east-1/s3/aws4_request", &date[..8]);
    let mut p = BTreeMap::from([
        ("X-Amz-Algorithm", "AWS4-HMAC-SHA256".into()),
        ("X-Amz-Credential", format!("{ACCESS}/{scope}")),
        ("X-Amz-Date", date.clone()),
        ("X-Amz-Expires", "60".into()),
        ("X-Amz-SignedHeaders", "host".into()),
    ]);
    if let Some(t) = token {
        p.insert("X-Amz-Security-Token", t.into());
    }
    let q = p
        .into_iter()
        .map(|(k, v)| format!("{}={}", pct(k), pct(&v)))
        .collect::<Vec<_>>()
        .join("&");
    let canon = format!("GET\n/test-bucket/public\n{q}\nhost:{addr}\n\nhost\nUNSIGNED-PAYLOAD");
    let ch = model::hex::encode(&Sha256::digest(canon.as_bytes()));
    let sts = format!("AWS4-HMAC-SHA256\n{date}\n{scope}\n{ch}");
    let sig = sigv4_signature(SECRET, &date[..8], &sts);
    format!("/test-bucket/public?{q}&X-Amz-Signature={sig}")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn temp_creds_presign_actions_dynamic_buckets_and_multipart_renewal() {
    let tmp = tempfile::tempdir().unwrap();
    let prov = Arc::new(Provider::default());
    let srv = start(
        Arc::new(MemoryStore::default()),
        tmp.path(),
        prov.clone(),
        memory_persistent_state(),
    )
    .await;
    let addr = srv.address;
    let tok = [(contracts::headers::amz::SECURITY_TOKEN, TOKEN)];

    assert_eq!(
        srv.st("PUT", "/test-bucket/public", b"data", &tok).await,
        200
    );
    let get = srv.call("GET", "/test-bucket/public", &[], &tok).await;
    assert!(get.status == 200 && get.body == b"data");

    for (qt, want) in [(Some(TOKEN), 200), (None, 400), (Some("bad"), 400)] {
        let h = vec![("host".into(), addr.to_string())];
        assert_eq!(
            send(addr, "GET", &presigned(addr, qt), vec![], h)
                .await
                .status,
            want
        );
    }
    for h in [
        &[][..],
        &[(contracts::headers::amz::SECURITY_TOKEN, "bad")][..],
    ] {
        assert_eq!(srv.st("GET", "/test-bucket/public", &[], h).await, 400);
    }
    let unk = ("AWS-unknown-key", Some(SECRET));
    assert_eq!(
        request_using(addr, "GET", "/test-bucket/public", vec![], &tok, unk)
            .await
            .status,
        403
    );
    assert_eq!(
        srv.st(
            "GET",
            "/test-bucket/public?X-Amz-Security-Token=other",
            &[],
            &tok
        )
        .await,
        400
    );

    let comb = format!("{TOKEN},{TOKEN}");
    let ch = [(contracts::headers::amz::SECURITY_TOKEN, comb.as_str())];
    let mut dup = signed_headers(
        addr,
        "GET",
        "/test-bucket/public",
        &[],
        &ch,
        (ACCESS, Some(SECRET)),
    );
    dup.remove(contracts::headers::amz::SECURITY_TOKEN);
    let mut dv: Vec<_> = dup.into_iter().collect();
    dv.extend([
        (contracts::headers::amz::SECURITY_TOKEN.into(), TOKEN.into()),
        (contracts::headers::amz::SECURITY_TOKEN.into(), TOKEN.into()),
    ]);
    let r = send(addr, "GET", "/test-bucket/public", vec![], dv).await;
    assert!(r.status == 400 && r.text().contains("InvalidToken"));

    prov.expired.store(true, Ordering::SeqCst);
    let exp = srv.call("GET", "/test-bucket/public", &[], &tok).await;
    assert!(exp.status == 400 && exp.text().contains("ExpiredToken"));
    prov.expired.store(false, Ordering::SeqCst);
    prov.revoked.store(true, Ordering::SeqCst);
    assert_eq!(srv.st("GET", "/test-bucket/public", &[], &tok).await, 403);
    prov.revoked.store(false, Ordering::SeqCst);

    assert_eq!(
        srv.st("PUT", "/test-bucket/private/key", b"secret", &tok)
            .await,
        200
    );
    let cp_p = [
        (contracts::headers::amz::SECURITY_TOKEN, TOKEN),
        ("x-amz-copy-source", "/test-bucket/private/key"),
    ];
    for (m, p, h) in [
        ("HEAD", "/test-bucket/private/key", &tok[..]),
        ("GET", "/test-bucket/private/key", &tok[..]),
        ("PUT", "/test-bucket/copy", &cp_p[..]),
    ] {
        assert_eq!(srv.st(m, p, &[], h).await, 403);
    }
    let lb = srv.call("GET", "/", &[], &tok).await;
    assert!(
        lb.status == 200
            && lb.text().contains("test-bucket")
            && !lb.text().contains("hidden-bucket")
    );

    for (m, p, act) in [
        ("PUT", "/test-bucket/k", "s3:PutObject"),
        ("GET", "/test-bucket/public", "s3:GetObject"),
        ("DELETE", "/test-bucket/k", "s3:DeleteObject"),
        ("GET", "/test-bucket?list-type=2", "s3:ListBucket"),
        ("GET", "/test-bucket?location", "s3:GetBucketLocation"),
        ("POST", "/test-bucket/k?uploads", "s3:PutObject"),
        (
            "GET",
            "/test-bucket/k?uploadId=m",
            "s3:ListMultipartUploadParts",
        ),
        (
            "GET",
            "/test-bucket?uploads",
            "s3:ListBucketMultipartUploads",
        ),
        (
            "DELETE",
            "/test-bucket/k?uploadId=m",
            "s3:AbortMultipartUpload",
        ),
        ("GET", "/", "s3:ListAllMyBuckets"),
    ] {
        *prov.denied.lock().unwrap() = Some(act.into());
        assert_eq!(srv.st(m, p, &[], &tok).await, 403, "{act}");
    }
    *prov.denied.lock().unwrap() = None;
    let cp = [
        (contracts::headers::amz::SECURITY_TOKEN, TOKEN),
        ("x-amz-copy-source", "/test-bucket/public"),
    ];
    assert_eq!(srv.st("PUT", "/test-bucket/copy", &[], &cp).await, 200);
    assert_eq!(srv.st("DELETE", "/test-bucket/copy", &[], &tok).await, 204);
    srv.stop().await;

    // Dynamic bucket authorization (create / 409 non-empty / delete) + multipart key renewal.
    use contracts::containers::{Container, Create, Directory, Kind};
    struct Buckets(Mutex<Vec<Container>>, Arc<MemoryStore>, AtomicU64);
    impl Directory for Buckets {
        fn containers(&self, _: Kind) -> Result<Vec<Container>> {
            Ok(self.0.lock().unwrap().clone())
        }
        fn enter(&self, _: DatasetId) -> Result<Box<dyn Send + Sync>> {
            Ok(Box::new(()))
        }
        fn create(&self, r: Create) -> Result<Container> {
            let mut b = self.0.lock().unwrap();
            if b.iter().any(|c| c.name == r.name) {
                return Err(Error::Conflict("exists".into()));
            }
            let ds = self.2.fetch_add(1, Ordering::SeqCst) + 1;
            let c = Container {
                kind: Kind::Bucket,
                id: r.name.clone(),
                name: r.name,
                dataset: ds,
                revision: ds,
                slot: 0,
                read_only: false,
                creation_token: None,
            };
            b.push(c.clone());
            Ok(c)
        }
        fn delete(&self, _: Kind, name: &str, rev: u64) -> Result<()> {
            let mut b = self.0.lock().unwrap();
            let c = b
                .iter()
                .find(|c| c.name == name && c.revision == rev)
                .ok_or(Error::NotFound)?;
            if !self
                .1
                .list_objects(DatasetId(c.dataset), "", None, 1)?
                .objects
                .is_empty()
            {
                return Err(Error::Conflict("not empty".into()));
            }
            b.retain(|c| c.name != name);
            Ok(())
        }
    }
    let store = Arc::new(MemoryStore::default());
    let prov = Arc::new(Provider::default());
    let mut cfg = Config::new(
        memory_persistent_state(),
        Arc::new(Buckets(Mutex::default(), store.clone(), AtomicU64::new(0))),
    );
    cfg.security.credential_provider = Some(prov.clone());
    let srv = Running::serve_config(store, cfg).await;
    *prov.denied.lock().unwrap() = Some("s3:CreateBucket".into());
    assert_eq!(srv.st("PUT", "/test-bucket", &[], &tok).await, 403);
    *prov.denied.lock().unwrap() = None;
    for (m, p, b, want) in [
        ("PUT", "/test-bucket", b"".as_slice(), 200),
        ("HEAD", "/test-bucket", b"", 200),
        ("PUT", "/test-bucket/key", b"data", 200),
        ("DELETE", "/test-bucket", b"", 409),
        ("DELETE", "/test-bucket/key", b"", 204),
        ("DELETE", "/test-bucket", b"", 204),
        ("HEAD", "/test-bucket", b"", 404),
    ] {
        assert_eq!(srv.st(m, p, b, &tok).await, want, "{m} {p}");
    }
    let gw = srv.gateway.clone();
    srv.stop().await;
    gw.quiesce(Duration::from_secs(5)).await.unwrap();

    let tmp = tempfile::tempdir().unwrap();
    let img = tmp.path().join("raw.img");
    let pool = pool::Pool::create_image(img, 128 << 20, volume::Limits::default()).unwrap();
    let srv = start(
        pool.offline_user_objects(),
        &tmp.path().join("tr"),
        Arc::new(Provider::default()),
        native_state(&pool),
    )
    .await;
    let id = srv.init_mpu("joined", &tok).await;
    let ren = [(contracts::headers::amz::SECURITY_TOKEN, RENEWED_TOKEN)];
    let cred = (RENEWED, Some(RENEWED_SECRET));
    let p1 = format!("/test-bucket/joined?partNumber=1&uploadId={id}");
    let part = request_using(srv.address, "PUT", &p1, b"renewed".to_vec(), &ren, cred).await;
    assert_eq!(part.status, 200);
    let lp = format!("/test-bucket/joined?uploadId={id}");
    assert_eq!(
        request_using(srv.address, "GET", &lp, vec![], &ren, cred)
            .await
            .status,
        200
    );
    let ups = request_using(
        srv.address,
        "GET",
        "/test-bucket?uploads",
        vec![],
        &ren,
        cred,
    )
    .await;
    assert!(ups.status == 200 && ups.text().contains(&id));
    let xml = complete_xml(&[(1, &part.etag(), None)]);
    assert_eq!(
        request_using(srv.address, "POST", &lp, xml, &ren, cred)
            .await
            .status,
        200
    );
    let get = srv.call("GET", "/test-bucket/joined", &[], &tok).await;
    assert!(get.status == 200 && get.body == b"renewed");
    srv.stop().await;
}
