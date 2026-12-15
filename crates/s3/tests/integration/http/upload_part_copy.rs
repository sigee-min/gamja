use super::*;

fn pattern_bytes(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| seed.wrapping_add((i as u8).wrapping_mul(31)) ^ ((i >> 8) as u8))
        .collect()
}

struct SourceGetDenyProvider;

#[async_trait::async_trait]
impl s3::CredentialProvider for SourceGetDenyProvider {
    async fn lookup(&self, access: &str) -> Result<Option<s3::SigningCredential>> {
        if access != ACCESS {
            return Ok(None);
        }
        Ok(Some(s3::SigningCredential {
            secret_key: SECRET.into(),
            session_token: None,
            expires_at: None,
            principal: "user:copy-part-tester".into(),
        }))
    }

    async fn authorize(&self, ak: &str, _: Option<&str>, act: &str, res: &str) -> Result<bool> {
        if ak != ACCESS {
            return Ok(false);
        }
        let Ok(s3) = contracts::authz::parse_s3_arn(res) else {
            return Ok(false);
        };
        let private = s3.key.as_deref().is_some_and(|k| k.starts_with("private/"));
        Ok(s3.bucket == "test-bucket" && !(act == "s3:GetObject" && private))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_upload_part_copy_multi_slice_complete_and_byte_for_byte_verify() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(MemoryStore::default());
    let srv = Running::start_cfg(store, dir.path(), |cfg| {
        cfg.security.bucket_directory =
            StaticDirectory::new([("test-bucket", DatasetId(1)), ("src-bucket", DatasetId(2))]);
        cfg.limits.max_object_bytes = 16 << 20;
        cfg.limits.max_spool_bytes = 64 << 20;
    })
    .await;

    // 5 MiB + 4 KiB source object in a separate bucket so cross-bucket copy and multi-part
    // minimum non-final part size (5 MiB) are both exercised end-to-end.
    let part1_len = 5 * 1024 * 1024;
    let part2_len = 4 * 1024;
    let source = pattern_bytes(part1_len + part2_len, 0x37);
    assert_eq!(srv.put("/src-bucket/big.bin", &source).await, 200);
    let src_etag = srv.req("HEAD", "/src-bucket/big.bin").await.etag();

    // Small second source for a third copied part without range header.
    let tail = pattern_bytes(1024, 0x91);
    assert_eq!(srv.put("/src-bucket/tail.bin", &tail).await, 200);

    let upload_id = srv.init_mpu("assembled.bin", &[]).await;

    // Part 1: exact 5 MiB slice with matching copy-source-if-match & explicit versionId=null.
    let range1 = format!("bytes=0-{}", part1_len - 1);
    let p1 = srv
        .part(
            "assembled.bin",
            &upload_id,
            1,
            &[],
            &[
                ("x-amz-copy-source", "/src-bucket/big.bin?versionId=null"),
                ("x-amz-copy-source-range", &range1),
                ("x-amz-copy-source-if-match", &src_etag),
            ],
        )
        .await;
    assert_eq!(p1.status, 200, "{}", p1.text());
    let p1_xml = p1.text();
    assert!(p1_xml.contains("<CopyPartResult"), "{p1_xml}");
    assert!(p1_xml.contains("<LastModified>"), "{p1_xml}");
    let p1_etag = p1.tag("ETag");
    let expected_p1_md5 = model::hex::encode(&Md5::digest(&source[..part1_len]));
    assert_eq!(p1_etag, format!("\"{expected_p1_md5}\""));

    // Idempotent retry of Part 1 returns identical ETag.
    let p1_retry = srv
        .part(
            "assembled.bin",
            &upload_id,
            1,
            &[],
            &[
                ("x-amz-copy-source", "src-bucket/big.bin"),
                ("x-amz-copy-source-range", &range1),
            ],
        )
        .await;
    assert_eq!(p1_retry.status, 200, "{}", p1_retry.text());
    assert_eq!(p1_retry.tag("ETag"), p1_etag);

    // Part 2: 5 MiB slice from offset 1024 (proves non-zero start offset & overlapping copy).
    let p2_start = 1024;
    let p2_end = p2_start + part1_len - 1;
    let range2 = format!("bytes={p2_start}-{p2_end}");
    let p2 = srv
        .part(
            "assembled.bin",
            &upload_id,
            2,
            &[],
            &[
                ("x-amz-copy-source", "src-bucket/big.bin"),
                ("x-amz-copy-source-range", &range2),
                ("x-amz-copy-source-if-none-match", "\"different-etag\""),
            ],
        )
        .await;
    assert_eq!(p2.status, 200, "{}", p2.text());
    let p2_etag = p2.tag("ETag");
    let expected_p2_md5 = model::hex::encode(&Md5::digest(&source[p2_start..=p2_end]));
    assert_eq!(p2_etag, format!("\"{expected_p2_md5}\""));

    // Part 3: final small part copied from remaining tail slice, then overwritten with tail.bin.
    let range3 = format!("bytes={part1_len}-{}", part1_len + part2_len - 1);
    let p3_initial = srv
        .part(
            "assembled.bin",
            &upload_id,
            3,
            &[],
            &[
                ("x-amz-copy-source", "src-bucket/big.bin"),
                ("x-amz-copy-source-range", &range3),
            ],
        )
        .await;
    assert_eq!(p3_initial.status, 200, "{}", p3_initial.text());

    // Overwrite Part 3 by copying full tail.bin without x-amz-copy-source-range.
    let p3 = srv
        .part(
            "assembled.bin",
            &upload_id,
            3,
            &[],
            &[("x-amz-copy-source", "src-bucket/tail.bin")],
        )
        .await;
    assert_eq!(p3.status, 200, "{}", p3.text());
    let p3_etag = p3.tag("ETag");
    let expected_p3_md5 = model::hex::encode(&Md5::digest(&tail));
    assert_eq!(p3_etag, format!("\"{expected_p3_md5}\""));

    // Complete multipart upload and verify final object byte-for-byte.
    let xml = complete_xml(&[
        (1, &p1_etag, None),
        (2, &p2_etag, None),
        (3, &p3_etag, None),
    ]);
    let done = srv.done_mpu("assembled.bin", &upload_id, &xml, &[]).await;
    assert_eq!(done.status, 200, "{}", done.text());

    let fetched = srv.get("/test-bucket/assembled.bin").await;
    assert_eq!(fetched.status, 200);
    let mut expected = Vec::with_capacity(part1_len * 2 + tail.len());
    expected.extend_from_slice(&source[..part1_len]);
    expected.extend_from_slice(&source[p2_start..=p2_end]);
    expected.extend_from_slice(&tail);
    assert_eq!(fetched.body.len(), expected.len());
    assert_eq!(fetched.body, expected);

    srv.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_upload_part_copy_preconditions_ranges_unsupported_and_iam() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(MemoryStore::default());
    let srv = Running::start_cfg(store, dir.path(), |cfg| {
        // Exercise the in-memory PutBuffer staging path as well.
        cfg.admission.memory_reserve = Some(Arc::new(|_| Ok(Box::new(()))));
    })
    .await;

    let payload = b"0123456789abcdef";
    assert_eq!(srv.put("/test-bucket/src.txt", payload).await, 200);
    assert_eq!(srv.put("/test-bucket/empty.txt", b"").await, 200);
    let src_etag = srv.req("HEAD", "/test-bucket/src.txt").await.etag();
    let upload_id = srv.init_mpu("dst.txt", &[]).await;

    // 1. copy_source_if_match failure -> 412 PreconditionFailed.
    let bad_if_match = srv
        .part(
            "dst.txt",
            &upload_id,
            1,
            &[],
            &[
                ("x-amz-copy-source", "test-bucket/src.txt"),
                (
                    "x-amz-copy-source-if-match",
                    "\"00000000000000000000000000000000\"",
                ),
            ],
        )
        .await;
    assert_eq!(bad_if_match.status, 412, "{}", bad_if_match.text());
    assert!(bad_if_match.text().contains("PreconditionFailed"));

    // 2. copy_source_if_none_match matching source ETag -> 412 PreconditionFailed.
    let bad_if_none = srv
        .part(
            "dst.txt",
            &upload_id,
            1,
            &[],
            &[
                ("x-amz-copy-source", "test-bucket/src.txt"),
                ("x-amz-copy-source-if-none-match", &src_etag),
            ],
        )
        .await;
    assert_eq!(bad_if_none.status, 412, "{}", bad_if_none.text());
    assert!(bad_if_none.text().contains("PreconditionFailed"));

    // 3. Out-of-bounds and malformed copy_source_range -> 400 InvalidArgument.
    for bad_range in [
        "bytes=0-16",
        "bytes=16-16",
        "bytes=10-5",
        "0-5",
        "bytes=0-",
        "bytes=-5",
        "bytes=0-1,2-3",
    ] {
        let res = srv
            .part(
                "dst.txt",
                &upload_id,
                1,
                &[],
                &[
                    ("x-amz-copy-source", "test-bucket/src.txt"),
                    ("x-amz-copy-source-range", bad_range),
                ],
            )
            .await;
        assert_eq!(res.status, 400, "range={bad_range}: {}", res.text());
        assert!(res.text().contains("InvalidArgument"), "range={bad_range}");
    }

    // Empty object rejects any byte range, but succeeds without a range header.
    let empty_ranged = srv
        .part(
            "dst.txt",
            &upload_id,
            1,
            &[],
            &[
                ("x-amz-copy-source", "test-bucket/empty.txt"),
                ("x-amz-copy-source-range", "bytes=0-0"),
            ],
        )
        .await;
    assert_eq!(empty_ranged.status, 400, "{}", empty_ranged.text());
    assert!(empty_ranged.text().contains("InvalidArgument"));

    let empty_full = srv
        .part(
            "dst.txt",
            &upload_id,
            1,
            &[],
            &[("x-amz-copy-source", "test-bucket/empty.txt")],
        )
        .await;
    assert_eq!(empty_full.status, 200, "{}", empty_full.text());
    let empty_etag = empty_full.tag("ETag");
    let done_empty = srv
        .done_mpu(
            "dst.txt",
            &upload_id,
            &complete_xml(&[(1, &empty_etag, None)]),
            &[],
        )
        .await;
    assert_eq!(done_empty.status, 200, "{}", done_empty.text());
    assert_eq!(srv.get("/test-bucket/dst.txt").await.body, b"");

    // 4. Unsupported versionId and date preconditions -> 501 NotImplemented.
    let upload_id2 = srv.init_mpu("dst2.txt", &[]).await;
    let ver_res = srv
        .part(
            "dst2.txt",
            &upload_id2,
            1,
            &[],
            &[("x-amz-copy-source", "test-bucket/src.txt?versionId=v1")],
        )
        .await;
    assert_eq!(ver_res.status, 501, "{}", ver_res.text());
    assert!(ver_res.text().contains("NotImplemented"));

    let mod_since = srv
        .part(
            "dst2.txt",
            &upload_id2,
            1,
            &[],
            &[
                ("x-amz-copy-source", "test-bucket/src.txt"),
                (
                    "x-amz-copy-source-if-modified-since",
                    "Mon, 01 Jan 2024 00:00:00 GMT",
                ),
            ],
        )
        .await;
    assert_eq!(mod_since.status, 501, "{}", mod_since.text());
    assert!(mod_since.text().contains("NotImplemented"));

    // 5. Non-existent upload -> 404 NoSuchUpload.
    let missing_upload = srv
        .part(
            "dst2.txt",
            "00000000000000000000000000000000",
            1,
            &[],
            &[("x-amz-copy-source", "test-bucket/src.txt")],
        )
        .await;
    assert_eq!(missing_upload.status, 404, "{}", missing_upload.text());
    assert!(missing_upload.text().contains("NoSuchUpload"));

    srv.stop().await;

    // 6. Unauthorized source s3:GetObject -> 403 AccessDenied via CredentialProvider.
    let mut cfg = Config::new(
        memory_persistent_state(),
        StaticDirectory::new([("test-bucket", DatasetId(1))]),
    );
    cfg.security.credential_provider = Some(Arc::new(SourceGetDenyProvider));
    let srv = Running::serve_config(Arc::new(MemoryStore::default()), cfg).await;

    assert_eq!(
        srv.put("/test-bucket/public/ok.txt", b"allowed-bytes")
            .await,
        200
    );
    assert_eq!(
        srv.put("/test-bucket/private/secret.txt", b"secret-bytes")
            .await,
        200
    );
    let iam_upload = srv.init_mpu("public/copy.txt", &[]).await;

    let denied = srv
        .part(
            "public/copy.txt",
            &iam_upload,
            1,
            &[],
            &[("x-amz-copy-source", "test-bucket/private/secret.txt")],
        )
        .await;
    assert_eq!(denied.status, 403, "{}", denied.text());
    assert!(denied.text().contains("AccessDenied"));

    let allowed_copy = srv
        .part(
            "public/copy.txt",
            &iam_upload,
            1,
            &[],
            &[
                ("x-amz-copy-source", "test-bucket/public/ok.txt"),
                ("x-amz-copy-source-range", "bytes=0-6"),
            ],
        )
        .await;
    assert_eq!(allowed_copy.status, 200, "{}", allowed_copy.text());
    let etag = allowed_copy.tag("ETag");
    let done = srv
        .done_mpu(
            "public/copy.txt",
            &iam_upload,
            &complete_xml(&[(1, &etag, None)]),
            &[],
        )
        .await;
    assert_eq!(done.status, 200, "{}", done.text());
    assert_eq!(
        srv.get("/test-bucket/public/copy.txt").await.body,
        b"allowed"
    );

    srv.stop().await;
}
