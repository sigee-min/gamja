use crate::support::*;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

async fn upload_chunked(srv: &Running, repo: &str, payload: &[u8], part_size: usize) -> String {
    let (mut loc, mut off) = (srv.begin(repo).await, 0);
    while off < payload.len() {
        let end = (off + part_size).min(payload.len());
        let r = srv
            .patch(
                &loc,
                &payload[off..end],
                Some(&format!("{off}-{}", end - 1)),
            )
            .await;
        assert_eq!(r.status, 202);
        loc = r.location();
        off = end;
    }
    let d = digest(payload);
    assert_eq!(srv.put(&param(&loc, "digest", &d), &[]).await.status, 201);
    d
}

#[tokio::test]
async fn fastcdc_dedup_range_lazy_pull_and_zero_copy_oci_projection() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("cdc-pool.img");
    let p = pool::Pool::create_image(img, 128 << 20, volume::Limits::default()).unwrap();
    let (cdc_puts, reads, read_b) = (
        Arc::new(AtomicU64::new(0)),
        Arc::new(AtomicU64::new(0)),
        Arc::new(AtomicU64::new(0)),
    );
    let objs_for_inspect = p.tenant_protocol_objects("cdc-registry").unwrap();
    let mut spy = HookObjects::new(objs_for_inspect.clone());
    let cp = cdc_puts.clone();
    spy.on_put = Some(Box::new(move |k, _| {
        if k.starts_with("cdc/chunks/") {
            cp.fetch_add(1, Ordering::Relaxed);
        }
    }));
    let (r1, rb1) = (reads.clone(), read_b.clone());
    spy.on_read_before = Some(Box::new(move |o, n| {
        if o.key.contains("/blobs/") {
            r1.fetch_add(1, Ordering::Relaxed);
            rb1.fetch_add(n, Ordering::Relaxed);
        }
        Ok(())
    }));
    let reset = || {
        for a in [&reads, &read_b] {
            a.store(0, Ordering::Relaxed);
        }
    };
    let recs = mem_tables();
    let srv = Running::with_stores(Arc::new(spy), recs, |_| {}).await;

    // 1. Storage-native 1-pass FastCDC dedup across modified prefix and cross-repo identical upload
    //    (zero user-space `cdc/chunks/` double-CDC puts).
    let v1 = pattern(512 * 1024, 4242);
    let mut v2 = pattern(4096, 9999);
    v2.extend_from_slice(&v1);

    let d1 = upload_chunked(&srv, "models/qwen", &v1, 192 * 1024).await;
    let d2 = upload_chunked(&srv, "models/qwen", &v2, 256 * 1024).await;
    assert_eq!(
        upload_chunked(&srv, "models/qwen-fork", &v1, 192 * 1024).await,
        d1
    );
    assert_eq!(cdc_puts.load(Ordering::Relaxed), 0);

    let chunk_handles = |repo: &str, d: &str| -> Vec<u64> {
        let key = format!(
            "private/blobs/{}/{}/",
            model::hex::encode(repo.as_bytes()),
            d.strip_prefix("sha256:").unwrap()
        );
        let mut page = objs_for_inspect
            .list_objects(DATASET, &key, None, 2)
            .unwrap();
        assert_eq!(page.objects.len(), 1);
        let obj = page.objects.pop().unwrap();
        let model::ObjectReference::Blob(rcpt) = obj.reference else {
            panic!("expected blob-backed OCI object");
        };
        let mut cur = p.blob().manifest(&rcpt).unwrap();
        let mut handles = Vec::new();
        while let Some(chunk) = cur.next_chunk().unwrap() {
            handles.push(chunk.handle);
        }
        handles
    };
    let h1 = chunk_handles("models/qwen", &d1);
    let h2 = chunk_handles("models/qwen", &d2);
    let h_fork = chunk_handles("models/qwen-fork", &d1);
    assert!(h1.len() >= 4);
    let shared = h2.iter().filter(|h| h1.contains(h)).count();
    assert!(shared >= h1.len().saturating_sub(2));
    assert_eq!(h_fork, h1);

    // 2. HTTP Range lazy-pull on GET and HEAD (206 & 416).
    let url = format!("/v2/models/qwen/blobs/{d1}");
    let len = v1.len();
    for (hdr, cr, s, e) in [
        ("bytes=0-127", format!("bytes 0-127/{len}"), 0, 128),
        (
            "bytes=200000-204095",
            format!("bytes 200000-204095/{len}"),
            200_000,
            204_096,
        ),
        (
            "bytes=-256",
            format!("bytes {}-{}/{len}", len - 256, len - 1),
            len - 256,
            len,
        ),
    ] {
        reset();
        let r = srv
            .req("GET", &url, &[], &[("range", hdr)], Some("reader"))
            .await;
        assert_eq!(
            (r.status, r.hdr("accept-ranges"), r.hdr("content-range")),
            (206, "bytes", cr.as_str())
        );
        assert_eq!(r.body, &v1[s..e]);
        assert!(read_b.load(Ordering::Relaxed) < (len as u64) / 2);

        reset();
        let h = srv
            .req("HEAD", &url, &[], &[("range", hdr)], Some("reader"))
            .await;
        assert_eq!(
            (h.status, h.hdr("accept-ranges"), h.hdr("content-range")),
            (206, "bytes", cr.as_str())
        );
        assert_eq!(
            (
                h.hdr("content-length"),
                h.body.is_empty(),
                reads.load(Ordering::Relaxed)
            ),
            ((e - s).to_string().as_str(), true, 0)
        );
    }
    for bad in [
        "bytes=9999999-",
        "bytes=500-100",
        "bytes=invalid",
        "bytes=0-1,2-3",
    ] {
        for m in ["GET", "HEAD"] {
            let err = srv
                .req(m, &url, &[], &[("range", bad)], Some("reader"))
                .await;
            assert_eq!(
                (err.status, err.hdr("content-range")),
                (416, format!("bytes */{len}").as_str())
            );
        }
    }

    // 3. Delete v1 from models/qwen -> shared chunks survive for qwen-fork.
    assert_eq!(srv.del(&url).await.status, 202);
    let fork = srv.get(&format!("/v2/models/qwen-fork/blobs/{d1}")).await;
    assert_eq!((fork.status, fork.body), (200, v1));
    srv.stop().await;
}
