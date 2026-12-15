//! Preflight rejection, leased PUT, Content-Encoding, and request deadlines.
use super::*;
use futures_util::StreamExt;
use hyper::body::Frame;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn reject_no_continue(
    srv: &Running,
    path: &str,
    declared: u64,
    extra: &[(&str, &str)],
) -> (u16, String) {
    let len = declared.to_string();
    let mut fields = vec![("content-length", len.as_str()), ("expect", "100-continue")];
    fields.extend_from_slice(extra);
    let mut sock = srv
        .write_head("PUT", path, &[], &fields, "Connection: close\r\n")
        .await;
    let mut resp = Vec::new();
    tokio::time::timeout(Duration::from_secs(1), async {
        while !resp.ends_with(b"\r\n\r\n") {
            resp.push(sock.read_u8().await.unwrap());
            assert!(resp.len() < 16384);
        }
    })
    .await
    .expect("header-rejectable request waited for body");
    let head = String::from_utf8(resp.clone()).unwrap();
    let status: u16 = head.split_whitespace().nth(1).unwrap().parse().unwrap();
    assert!(status >= 200, "body polled before rejection: {head}");
    let r = tokio::time::timeout(Duration::from_secs(1), sock.read_to_end(&mut resp)).await;
    r.unwrap().unwrap();
    (status, String::from_utf8(resp).unwrap())
}

fn no_spools(path: &Path) {
    assert!(!path.join("temporary").exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn preflight_rejects_and_leased_put_verifies_md5_with_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(MemoryStore::default());
    let srv = Running::start(store.clone(), dir.path()).await;

    let id = srv.init_mpu("multipart", &[]).await;
    let lim = srv.gateway.config().limits.max_object_bytes;
    let mp = format!("/test-bucket/multipart?partNumber=1&uploadId={id}");
    for path in ["/test-bucket/oversized", mp.as_str()] {
        let (st, resp) = reject_no_continue(&srv, path, lim + 1, &[]).await;
        assert!(st == 400 && resp.contains("<Code>EntityTooLarge</Code>"));
        no_spools(dir.path());
    }
    assert!(store.objects.lock().unwrap().is_empty());

    assert_eq!(srv.put("/test-bucket/existing", b"original").await, 200);
    for (k, h, v) in [
        ("existing", "if-none-match", "*"),
        ("existing", "if-match", "\"wrong\""),
        ("missing", "if-match", "*"),
    ] {
        let p = format!("/test-bucket/{k}");
        let (st, resp) = reject_no_continue(&srv, &p, 1 << 20, &[(h, v)]).await;
        assert!(st == 412 && resp.contains("<Code>PreconditionFailed</Code>"));
        no_spools(dir.path());
    }
    let big = "x".repeat(2049);
    let h = [
        ("x-amz-copy-source", "/test-bucket/existing"),
        ("x-amz-metadata-directive", "REPLACE"),
        ("x-amz-meta-description", &big),
    ];
    let copy = srv.call("PUT", "/test-bucket/bad-copy", &[], &h).await;
    assert!(copy.status == 400 && copy.text().contains("<Code>MetadataTooLarge</Code>"));
    assert!(!dir.path().join("temporary").exists());
    srv.stop().await;

    struct Lease(Arc<AtomicU64>, u64);
    impl Drop for Lease {
        fn drop(&mut self) {
            self.0.fetch_sub(self.1, Ordering::Relaxed);
        }
    }
    for native in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(MemoryStore::default());
        let used = Arc::new(AtomicU64::new(0));
        let u = used.clone();
        let res = Arc::new(move |bytes| {
            if bytes == b"fallback".len() {
                return Err(Error::ResourceExhausted("exhausted".into()));
            }
            u.fetch_add(bytes as u64, Ordering::Relaxed);
            Ok(Box::new(Lease(u.clone(), bytes as u64)) as Box<dyn std::any::Any + Send>)
        });
        let srv = Running::start_cfg(store.clone(), dir.path(), |c| {
            if native {
                c.admission.put_memory_reserve = Some(res);
            } else {
                c.admission.memory_reserve = Some(Arc::new(move |b| Ok(res(b)? as Box<dyn Send>)));
            }
        })
        .await;
        let bytes = vec![81u8; contracts::MAX_BUFFERED_PUT_BYTES];
        let bad = [("content-md5", "AAAAAAAAAAAAAAAAAAAAAA==")];
        assert_eq!(srv.st("PUT", "/test-bucket/buf", &bytes, &bad).await, 400);
        assert!(
            used.load(Ordering::Relaxed) == 0 && store.buffered_puts.load(Ordering::Relaxed) == 0
        );
        assert_eq!(srv.put("/test-bucket/buf", &bytes).await, 200);
        assert!(
            store.buffered_puts.load(Ordering::Relaxed) == 1 && used.load(Ordering::Relaxed) == 0
        );
        assert_eq!(
            Sha256::digest(&srv.get("/test-bucket/buf").await.body),
            Sha256::digest(&bytes)
        );
        assert_eq!(srv.put("/test-bucket/buf", b"fallback").await, 200);
        assert_eq!(store.buffered_puts.load(Ordering::Relaxed), 1);
        no_spools(dir.path());
        srv.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn content_encoding_copy_aws_chunked_and_native_multipart_reopen() {
    use base64::Engine;
    let gz = model::hex::decode_vec("1f8b08000000000002ffcb2f482c2c4d5548afca2c5048aa2c492d56282e49ac5448cd4bce4f494de10200ab3787c41f000000").unwrap();
    async fn assert_enc(srv: &Running, key: &str, enc: Option<&str>, gz: &[u8]) {
        for m in ["GET", "HEAD"] {
            let r = srv.req(m, &format!("/test-bucket/{key}")).await;
            assert_eq!(r.status, 200);
            let got = r
                .headers
                .get("content-encoding")
                .and_then(|v| v.to_str().ok());
            assert!(got == enc && r.hdr("content-length") == gz.len().to_string());
            if m == "GET" {
                assert_eq!(r.body, gz);
            }
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let srv = Running::start(Arc::new(MemoryStore::default()), dir.path()).await;
    let gh = [("content-encoding", "gzip")];
    assert_eq!(srv.st("PUT", "/test-bucket/gzip", &gz, &gh).await, 200);
    assert_enc(&srv, "gzip", Some("gzip"), &gz).await;
    let rg = srv
        .call("GET", "/test-bucket/gzip", &[], &[("range", "bytes=0-9")])
        .await;
    assert!(rg.status == 206 && rg.hdr("content-encoding") == "gzip" && rg.body == gz[..10]);

    let c1 = [("x-amz-copy-source", "/test-bucket/gzip")];
    let c2 = [
        ("x-amz-copy-source", "/test-bucket/gzip"),
        ("x-amz-metadata-directive", "REPLACE"),
        ("content-encoding", "gzip, br"),
    ];
    let c3 = [
        ("x-amz-copy-source", "/test-bucket/gzip"),
        ("x-amz-metadata-directive", "REPLACE"),
    ];
    for (k, h, w) in [
        ("cp", &c1[..], Some("gzip")),
        ("rep", &c2[..], Some("gzip, br")),
        ("clr", &c3[..], None),
    ] {
        assert_eq!(
            srv.st("PUT", &format!("/test-bucket/{k}"), &[], h).await,
            200
        );
        assert_enc(&srv, k, w, &gz).await;
    }
    let long = "x".repeat(513);
    for bad in [
        "gzip,,br",
        "gzip;level=1",
        "aws-chunked",
        "gzip, aws-chunked",
        long.as_str(),
    ] {
        let h = [("content-encoding", bad)];
        assert_eq!(srv.st("PUT", "/test-bucket/bad", &gz, &h).await, 400);
    }
    let cc = [("cache-control", "no-cache")];
    assert_eq!(srv.st("PUT", "/test-bucket/unsup", &gz, &cc).await, 501);

    let ck = base64::engine::general_purpose::STANDARD.encode(crc32fast::hash(&gz).to_be_bytes());
    let dec = gz.len().to_string();
    for (k, cod, want) in [
        ("aws", "aws-chunked", None),
        ("agz", "gzip, aws-chunked", Some("gzip")),
    ] {
        let mut fr = format!("{:x}\r\n", gz.len()).into_bytes();
        fr.extend(&gz);
        fr.extend(format!("\r\n0\r\n\r\nx-amz-checksum-crc32: {ck}\r\n\r\n").into_bytes());
        let h = [
            ("content-encoding", cod),
            (
                contracts::headers::amz::CONTENT_SHA256,
                "STREAMING-UNSIGNED-PAYLOAD-TRAILER",
            ),
            ("x-amz-decoded-content-length", &dec),
            (
                contracts::headers::amz::TRAILER,
                contracts::headers::amz::CHECKSUM_CRC32,
            ),
        ];
        assert_eq!(
            srv.st("PUT", &format!("/test-bucket/{k}"), &fr, &h).await,
            200
        );
        assert_enc(&srv, k, want, &gz).await;
    }
    srv.stop().await;

    let dir = tempfile::tempdir().unwrap();
    let (img, tr) = (dir.path().join("pool.img"), dir.path().join("temporary"));
    let pool = pool::Pool::create_image(&img, 32 << 20, volume::Limits::default()).unwrap();
    let srv = Running::start_native(&pool, &tr).await;
    let id = srv.init_mpu("mp-gz", &gh).await;
    let etag = srv.part("mp-gz", &id, 1, &gz, &[]).await.etag();
    srv.stop().await;
    drop(pool);
    if tr.exists() {
        std::fs::remove_dir_all(&tr).unwrap();
    }
    let pool = pool::Pool::open(&[img], volume::Limits::default()).unwrap();
    let srv = Running::start_native(&pool, &tr).await;
    let xml = complete_xml(&[(1, &etag, None)]);
    assert_eq!(srv.done_mpu("mp-gz", &id, &xml, &[]).await.status, 200);
    assert_enc(&srv, "mp-gz", Some("gzip"), &gz).await;
    srv.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn keepalive_body_budget_and_stalled_put_or_response_expire_without_leak() {
    let dir = tempfile::tempdir().unwrap();
    let srv = Running::start_cfg(Arc::new(MemoryStore::default()), dir.path(), |c| {
        c.limits.request_timeout = Duration::from_millis(250);
    })
    .await;
    type TB = http_body_util::combinators::UnsyncBoxBody<Bytes, std::io::Error>;
    let io =
        hyper_util::rt::TokioIo::new(tokio::net::TcpStream::connect(srv.address).await.unwrap());
    let (mut sender, conn) = hyper::client::conn::http1::handshake::<_, TB>(io)
        .await
        .unwrap();
    let client = tokio::spawn(conn);
    let empty = Full::new(Bytes::new())
        .map_err(|n| match n {})
        .boxed_unsync();
    let r1 = http::Request::builder()
        .uri("/test-bucket/first")
        .header("host", srv.address.to_string())
        .body(empty)
        .unwrap();
    let r = sender.send_request(r1).await.unwrap();
    assert_eq!(r.status(), http::StatusCode::FORBIDDEN);
    r.into_body().collect().await.unwrap();

    tokio::time::sleep(Duration::from_millis(160)).await;
    let bytes = vec![42u8; 1024];
    let f1 = futures_util::stream::once(async {
        Ok::<_, std::io::Error>(Frame::data(Bytes::from(vec![42; 256])))
    });
    let f2 = futures_util::stream::once(async {
        tokio::time::sleep(Duration::from_millis(160)).await;
        Ok::<_, std::io::Error>(Frame::data(Bytes::from(vec![42; 768])))
    });
    let mut req = http::Request::builder()
        .method("PUT")
        .uri("/test-bucket/reused")
        .header("content-length", 1024);
    for (k, v) in signed_headers(
        srv.address,
        "PUT",
        "/test-bucket/reused",
        &bytes,
        &[],
        (ACCESS, Some(SECRET)),
    ) {
        req = req.header(k, v);
    }
    tokio::time::timeout(Duration::from_secs(1), sender.ready())
        .await
        .unwrap()
        .unwrap();
    let sb = http_body_util::StreamBody::new(f1.chain(f2)).boxed_unsync();
    let r = sender.send_request(req.body(sb).unwrap()).await.unwrap();
    assert_eq!(r.status(), http::StatusCode::OK);
    r.into_body().collect().await.unwrap();
    drop(sender);
    client.await.unwrap().unwrap();
    srv.stop().await;

    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(MemoryStore::default());
    let srv = Running::start_cfg(store.clone(), dir.path(), |c| {
        c.limits.request_timeout = Duration::from_millis(100);
    })
    .await;
    let body = vec![23u8; 128 * 1024];
    let cl = format!("Content-Length: {}\r\n", body.len());
    let mut sock = srv
        .write_head("PUT", "/test-bucket/stalled", &body, &[], &cl)
        .await;
    sock.write_all(&body[..65536]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(160)).await;
    let _ = tokio::time::timeout(
        Duration::from_secs(1),
        sock.take(4096).read_to_end(&mut Vec::new()),
    )
    .await;
    assert!(store.objects.lock().unwrap().is_empty());
    srv.gateway.quiesce(Duration::from_secs(1)).await.unwrap();
    srv.stop().await;

    struct LongRead(AtomicBool, AtomicBool);
    impl ObjectService for LongRead {
        fn head_object(&self, ds: DatasetId, k: &str) -> Result<ObjectInfo> {
            let receipt = PreparedReceipt {
                dataset_id: ds,
                operation_id: OperationId(1),
                content_hash: ChunkId([0; 32]),
                logical_bytes: 64 << 20,
            };
            ObjectInfo::from_blob(
                CommittedObject {
                    dataset_id: ds,
                    key: k.into(),
                    generation: 1,
                    receipt,
                },
                vec![],
            )
        }
        fn get_range(&self, _: &ObjectInfo, _: u64, len: u64, out: &mut dyn Write) -> Result<()> {
            self.0.store(true, Ordering::Release);
            let res =
                (0..len / 65536).try_for_each(|_| out.write_all(&[7; 65536]).map_err(Error::from));
            self.1.store(true, Ordering::Release);
            res
        }
        fn put_object(
            &self,
            _: DatasetId,
            _: &str,
            _: &mut dyn Read,
            _: ObjectCondition,
            _: &[u8],
        ) -> Result<model::PutOutcome> {
            Err(Error::NotFound)
        }
        fn delete_object(&self, _: DatasetId, _: &str, _: ObjectCondition) -> Result<()> {
            Err(Error::NotFound)
        }
        fn list_objects(
            &self,
            _: DatasetId,
            _: &str,
            _: Option<&str>,
            _: usize,
        ) -> Result<ObjectPage> {
            Err(Error::NotFound)
        }
        fn rename_object(&self, _: DatasetId, _: &str, _: &str) -> Result<()> {
            Err(Error::NotFound)
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(LongRead(AtomicBool::new(false), AtomicBool::new(false)));
    let srv = Running::start_cfg(store.clone(), dir.path(), |c| {
        c.limits.request_timeout = Duration::from_millis(120);
    })
    .await;
    let sock = srv
        .write_head("GET", "/test-bucket/large", &[], &[], "")
        .await;
    wait_for(Duration::from_secs(2), || store.1.load(Ordering::Acquire)).await;
    assert!(store.0.load(Ordering::Acquire));
    srv.gateway.quiesce(Duration::from_secs(1)).await.unwrap();
    drop(sock);
    srv.stop().await;
}
