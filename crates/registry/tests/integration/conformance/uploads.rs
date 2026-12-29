use crate::support::*;

#[tokio::test]
async fn resumable_upload_offset_owner_and_final_body_survive_native_reopen() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("native.img");
    let p = pool(&img);
    let srv = Running::start(&p).await;

    let loc = srv.begin("nested/repo__name").await;
    let patch = srv.patch(&loc, b"abc", Some("0-2")).await;
    assert_eq!((patch.status, patch.hdr("range")), (202, "0-2"));
    let loc = patch.location();
    let wrong_repo = path(&loc).replace("/nested/repo__name/", "/elsewhere/");
    assert_eq!(
        srv.req("GET", &wrong_repo, &[], &[], Some("writer"))
            .await
            .status,
        404
    );
    let bad = srv.patch(&loc, b"wrong", Some("0-4")).await;
    assert_eq!((bad.status, bad.hdr("range")), (416, "0-2"));
    assert!(
        [403, 404].contains(
            &srv.req("GET", &path(&loc), &[], &[], Some("other"))
                .await
                .status
        )
    );

    // Disconnected PATCH must not ack offset or create native pending preparations.
    let disc = srv.begin("disconnect").await;
    let mut sock = tokio::net::TcpStream::connect(srv.address).await.unwrap();
    let head = format!(
        "PATCH {} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer writer\r\nContent-Type: application/octet-stream\r\nContent-Range: 0-1023\r\nContent-Length: 1024\r\nConnection: close\r\n\r\n",
        path(&disc),
        srv.address
    );
    sock.write_all(head.as_bytes()).await.unwrap();
    sock.write_all(b"short").await.unwrap();
    sock.shutdown().await.unwrap();
    let _ = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        sock.take(16384).read_to_end(&mut Vec::new()),
    )
    .await
    .unwrap();
    let st = srv.req("GET", &path(&disc), &[], &[], Some("writer")).await;
    assert_eq!((st.status, st.hdr("range")), (204, "0-0"));
    assert_eq!(p.blob().stats().unwrap().pending_operations, 0);
    assert_eq!(srv.del(&path(&disc)).await.status, 204);

    srv.stop().await;
    drop(p);

    let p = pool::Pool::open(&[img], volume::Limits::default()).unwrap();
    let srv = Running::configured(&p, |c| {
        (
            c.max_blob_bytes,
            c.max_patch_bytes,
            c.max_spool_bytes,
            c.max_uploads,
        ) = (64, 32, 64, 1);
    })
    .await;
    assert_eq!(
        srv.req("POST", "/v2/quota/blobs/uploads/", &[], &[], Some("writer"))
            .await
            .status,
        429
    );
    assert_eq!(srv.patch(&loc, &[1; 33], Some("3-35")).await.status, 413);
    let st = srv.req("GET", &path(&loc), &[], &[], Some("writer")).await;
    assert_eq!((st.status, st.hdr("range")), (204, "0-2"));

    let d = digest(b"abcdefg");
    let h = [
        ("content-type", "application/octet-stream"),
        ("content-range", "3-6"),
    ];
    let fin = srv
        .req(
            "PUT",
            &param(&st.location(), "digest", &d),
            b"defg",
            &h,
            Some("writer"),
        )
        .await;
    assert_eq!(fin.status, 201);
    let bp = path(&fin.location());
    let get = srv.get(&bp).await;
    assert_eq!(
        (
            get.status,
            get.body.as_slice(),
            get.hdr("docker-content-digest")
        ),
        (200, b"abcdefg".as_slice(), d.as_str())
    );
    let rng = srv
        .req("GET", &bp, &[], &[("range", "bytes=2-4")], Some("reader"))
        .await;
    assert_eq!(
        (rng.status, rng.body.as_slice(), rng.hdr("content-range")),
        (206, b"cde".as_slice(), "bytes 2-4/7")
    );
    let hd = srv.head(&bp).await;
    assert_eq!(
        (hd.status, hd.hdr("content-length"), hd.body.is_empty()),
        (200, "7", true)
    );

    let first = srv.begin("quota").await;
    assert_eq!(
        srv.req("POST", "/v2/quota/blobs/uploads/", &[], &[], Some("writer"))
            .await
            .status,
        429
    );
    assert_eq!(srv.del(&path(&first)).await.status, 204);
    assert_ne!(first, srv.begin("quota").await);
    srv.stop().await;
}

#[tokio::test]
async fn digest_rejection_authentication_mount_and_monolithic_uploads() {
    let dir = tempfile::tempdir().unwrap();
    let p = pool(&dir.path().join("native.img"));
    let srv = Running::start(&p).await;

    let unauth = srv.req("GET", "/v2/", &[], &[], None).await;
    assert_eq!(
        (
            unauth.status,
            unauth.headers.contains_key("www-authenticate")
        ),
        (401, true)
    );
    assert_eq!(unauth.error_code(), "UNAUTHORIZED");
    let denied = srv
        .req(
            "POST",
            "/v2/source/blobs/uploads/",
            &[],
            &[],
            Some("reader"),
        )
        .await;
    assert_eq!(
        (
            denied.status,
            denied.headers.contains_key("www-authenticate")
        ),
        (403, false)
    );

    let loc = srv.begin("source").await;
    let bad = digest(b"expected");
    let h = [("content-type", "application/octet-stream")];
    let fail = srv
        .req(
            "PUT",
            &param(&loc, "digest", &bad),
            b"different",
            &h,
            Some("writer"),
        )
        .await;
    assert_eq!(
        (fail.status, fail.error_code().as_str()),
        (400, "DIGEST_INVALID")
    );
    assert_eq!(
        srv.head(&format!("/v2/source/blobs/{bad}")).await.status,
        404
    );

    let d = srv.blob("source", b"shared bytes").await;
    assert_eq!(
        srv.head(&format!("/v2/destination/blobs/{d}")).await.status,
        404
    );
    let mpath = format!("/v2/destination/blobs/uploads/?mount={d}&from=source");
    assert_eq!(
        srv.req("POST", &mpath, &[], &[], Some("destination"))
            .await
            .status,
        202
    );
    assert_eq!(
        srv.req(
            "HEAD",
            &format!("/v2/destination/blobs/{d}"),
            &[],
            &[],
            Some("destination")
        )
        .await
        .status,
        404
    );
    let mnt = srv.req("POST", &mpath, &[], &[], Some("writer")).await;
    assert_eq!(mnt.status, 201);
    assert_eq!(srv.get(&path(&mnt.location())).await.body, b"shared bytes");
    assert_eq!(srv.del(&format!("/v2/source/blobs/{d}")).await.status, 202);
    assert_eq!(srv.head(&format!("/v2/source/blobs/{d}")).await.status, 404);
    assert_eq!(
        srv.get(&format!("/v2/destination/blobs/{d}")).await.body,
        b"shared bytes"
    );

    let bytes = b"single POST blob";
    let md = digest(bytes);
    let mono = srv
        .req(
            "POST",
            &format!("/v2/monolithic/blobs/uploads/?digest={md}"),
            bytes,
            &h,
            Some("writer"),
        )
        .await;
    assert_eq!(mono.status, 201);
    assert_eq!(srv.get(&path(&mono.location())).await.body, bytes);
    let empty = srv.blob("monolithic", b"").await;
    let hd = srv.head(&format!("/v2/monolithic/blobs/{empty}")).await;
    assert_eq!((hd.status, hd.hdr("content-length")), (200, "0"));
    srv.stop().await;
}

#[tokio::test]
async fn multi_pod_stateless_chunked_upload_handoff_cancel_and_stream_disconnect() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let dir = tempfile::tempdir().unwrap();
    let p = pool(&dir.path().join("multipod.img"));
    let objs = p.tenant_protocol_objects("multipod-blobs").unwrap();
    let recs = mem_tables();

    // Start two independent gateway pods sharing the exact same PersistentState with zero local disk.
    let pod_a = Running::with_stores(objs.clone(), recs.clone(), |c| {
        c.stream_buffer_bytes = 4096;
        c.stream_buffer_count = 2;
    })
    .await;
    let pod_b = Running::with_stores(objs.clone(), recs.clone(), |c| {
        c.stream_buffer_bytes = 4096;
        c.stream_buffer_count = 2;
    })
    .await;

    // 1. Pod A initiates -> Pod B streams chunk 1 (> inline buffer) -> Pod A streams chunk 2 ->
    //    Pod B finalizes -> Pod A reads full blob and byte range.
    let part1 = pattern(48 * 1024, 101);
    let part2 = pattern(48 * 1024, 202);
    let mut full = Vec::with_capacity(part1.len() + part2.len());
    full.extend_from_slice(&part1);
    full.extend_from_slice(&part2);
    let want = digest(&full);

    let loc = pod_a.begin("scaleout/app").await;
    let p1 = pod_b
        .patch(&loc, &part1, Some(&format!("0-{}", part1.len() - 1)))
        .await;
    assert_eq!((p1.status, p1.hdr("range")), (202, "0-49151"));
    let p2 = pod_a
        .patch(
            &loc,
            &part2,
            Some(&format!("{}-{}", part1.len(), full.len() - 1)),
        )
        .await;
    assert_eq!((p2.status, p2.hdr("range")), (202, "0-98303"));
    let fin = pod_b.put(&param(&loc, "digest", &want), &[]).await;
    assert_eq!(fin.status, 201);

    let get = pod_a.get(&format!("/v2/scaleout/app/blobs/{want}")).await;
    assert_eq!((get.status, get.body), (200, full.clone()));
    let rng = pod_b
        .req(
            "GET",
            &format!("/v2/scaleout/app/blobs/{want}"),
            &[],
            &[("range", "bytes=4096-8191")],
            Some("reader"),
        )
        .await;
    assert_eq!((rng.status, rng.body.as_slice()), (206, &full[4096..8192]));
    assert_eq!(pod_a.gateway.durable_spool_counters().unwrap(), (0, 0));
    assert!(
        objs.list_objects(DATASET, "upload-data/", None, 128)
            .unwrap()
            .objects
            .is_empty()
    );
    for pfx in ["gc/", "part/", "intent/"] {
        assert!(list_upload_keys(&recs, pfx).is_empty());
    }

    // 2. Cross-pod cancel: Pod A starts & streams part -> Pod B deletes upload cleanly without underflow.
    let cancel_loc = pod_a.begin("scaleout/cancel").await;
    let cpart = pattern(32 * 1024, 303);
    assert_eq!(pod_a.patch(&cancel_loc, &cpart, None).await.status, 202);
    assert_eq!(pod_b.del(&path(&cancel_loc)).await.status, 204);
    assert_eq!(pod_a.gateway.durable_spool_counters().unwrap(), (0, 0));
    assert!(
        objs.list_objects(DATASET, "upload-data/", None, 128)
            .unwrap()
            .objects
            .is_empty()
    );
    // Subsequent upload on Pod B still succeeds (verifies no quota underflow after cross-pod cleanup).
    let after = pod_b.blob("scaleout/cancel", b"after-cross-pod-gc").await;
    assert_eq!(
        pod_a
            .get(&format!("/v2/scaleout/cancel/blobs/{after}"))
            .await
            .body,
        b"after-cross-pod-gc"
    );

    // 3. Disconnected streamed (> inline buffer) PATCH aborts put_object cleanly with zero pending ops or leaks.
    let disc = pod_a.begin("scaleout/disconnect").await;
    let mut sock = tokio::net::TcpStream::connect(pod_a.address).await.unwrap();
    let head = format!(
        "PATCH {} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer writer\r\nContent-Type: application/octet-stream\r\nContent-Range: 0-65535\r\nContent-Length: 65536\r\nConnection: close\r\n\r\n",
        path(&disc),
        pod_a.address
    );
    sock.write_all(head.as_bytes()).await.unwrap();
    sock.write_all(&pattern(20 * 1024, 404)).await.unwrap();
    sock.shutdown().await.unwrap();
    let _ = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        sock.take(16384).read_to_end(&mut Vec::new()),
    )
    .await
    .unwrap();
    let st = pod_b
        .req("GET", &path(&disc), &[], &[], Some("writer"))
        .await;
    assert_eq!((st.status, st.hdr("range")), (204, "0-0"));
    assert_eq!(p.blob().stats().unwrap().pending_operations, 0);
    assert!(list_upload_keys(&recs, "intent/").is_empty());
    assert!(
        objs.list_objects(DATASET, "upload-data/", None, 128)
            .unwrap()
            .objects
            .is_empty()
    );
    assert_eq!(pod_a.del(&path(&disc)).await.status, 204);
    assert_eq!(pod_a.gateway.durable_spool_counters().unwrap(), (0, 0));

    pod_a.stop().await;
    pod_b.stop().await;
    assert_eq!(ctl(&recs), (0, 0));
}
