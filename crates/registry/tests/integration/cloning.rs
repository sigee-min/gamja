use crate::support::*;
use contracts::{
    ObjectService,
    table::{
        EnsurePlatformTablesReply, EnsurePlatformTablesRequest, KeyScalar, PartitionDirectoryPort,
        PartitionDirectorySnapshot, PartitionRange, PlatformTableClient, PlatformTableEnsurePort,
        TableId, TableName, TablePort, TableSchema, UpdateItemReq, UpdateItemResp,
    },
    test_support::MemTable,
};
use model::*;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
};

struct Counters {
    clones: AtomicUsize,
    reads: AtomicU64,
    read_calls: AtomicUsize,
    lost: AtomicBool,
}

async fn start_clone(
    p: &pool::Pool,
    recs: PlatformTableClient,
    lost: bool,
) -> (
    Running,
    Arc<dyn ObjectService>,
    PlatformTableClient,
    Arc<Counters>,
) {
    let ctr = Arc::new(Counters {
        clones: AtomicUsize::new(0),
        reads: AtomicU64::new(0),
        read_calls: AtomicUsize::new(0),
        lost: AtomicBool::new(lost),
    });
    let mut h = HookObjects::new(p.tenant_protocol_objects("clone-blobs").unwrap());
    let (c1, c2) = (ctr.clone(), ctr.clone());
    h.on_read_before = Some(Box::new(move |o, n| {
        if o.key.starts_with("upload-data/") {
            c1.read_calls.fetch_add(1, Ordering::Relaxed);
            c1.reads.fetch_add(n, Ordering::Relaxed);
        }
        Ok(())
    }));
    h.on_clone_after = Some(Box::new(move || {
        c2.clones.fetch_add(1, Ordering::Relaxed);
        if c2.lost.swap(false, Ordering::AcqRel) {
            return Err(Error::OutcomeUnknown("injected clone reply loss".into()));
        }
        Ok(())
    }));
    let objs: Arc<dyn ObjectService> = Arc::new(h);
    let srv = Running::with_stores(objs.clone(), recs.clone(), |_| {}).await;
    (srv, objs, recs, ctr)
}

#[tokio::test]
async fn native_clone_rejects_bad_digest_recovers_lost_reply_and_blocks_corrupted_source() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("pool.img");
    let body = pattern(128 * 1024, 17);
    let lost_target;
    let shared_recs = mem_tables();
    {
        let p = pool(&img);
        let (srv, objs, _recs, ctr) = start_clone(&p, shared_recs.clone(), true).await;

        // 1. Wrong digest fails immediately via ingress-recorded SHA-256 (0 bytes downloaded),
        // without quota leak on cancel.
        let loc = srv.begin("wrong").await;
        let bad = srv
            .put(&param(&loc, "digest", &digest(b"wrong")), &body)
            .await;
        assert_eq!(bad.status, 400);
        assert_eq!(bad.error_code(), "DIGEST_INVALID");
        assert_eq!(
            (
                ctr.clones.load(Ordering::Relaxed),
                ctr.read_calls.load(Ordering::Relaxed),
                ctr.reads.load(Ordering::Relaxed),
            ),
            (0, 0, 0)
        );
        assert_eq!(srv.del(&path(&loc)).await.status, 204);
        assert_eq!(srv.gateway.durable_spool_counters().unwrap().1, 0);

        // 2. Lost clone reply is not auto-retried and preserves source + quota across reopen.
        let loc = srv.begin("lost").await;
        lost_target = param(&loc, "digest", &digest(&body));
        assert_eq!(srv.put(&lost_target, &body).await.status, 503);
        let (durable_uploads, durable_bytes) = srv.gateway.durable_spool_counters().unwrap();
        assert_eq!(
            (
                ctr.clones.load(Ordering::Relaxed),
                ctr.read_calls.load(Ordering::Relaxed),
                durable_uploads,
                durable_bytes,
            ),
            (1, 0, 1, body.len() as u64)
        );
        assert_eq!(
            objs.list_objects(DATASET, "upload-data/", None, 128)
                .unwrap()
                .objects
                .len(),
            1
        );
        srv.stop().await;
    }

    // 3. Reopen resolves lost clone reply on explicit retry with zero re-downloads and cleans up.
    let p = pool::Pool::open(std::slice::from_ref(&img), volume::Limits::default()).unwrap();
    let (srv, objs, recs, ctr) = start_clone(&p, shared_recs, false).await;
    let res = srv.put(&lost_target, &[]).await;
    assert_eq!(
        (
            res.status,
            ctr.clones.load(Ordering::Relaxed),
            ctr.read_calls.load(Ordering::Relaxed),
            ctr.reads.load(Ordering::Relaxed),
        ),
        (201, 1, 0, 0)
    );
    assert_eq!(srv.gateway.durable_spool_counters().unwrap(), (0, 0));
    assert!(list_upload_keys(&recs, "gc/").is_empty());
    assert!(
        objs.list_objects(DATASET, "upload-data/", None, 128)
            .unwrap()
            .objects
            .is_empty()
    );
    assert_eq!(srv.get(&path(&res.location())).await.body, body);

    // 4. Staged part record missing provenance (`sha256`/`object_version`) fails deserialization
    // cleanly without cloning or falling back to a blind copy.
    let corrupt = pattern(128 * 1024, 99);
    let loc = srv.begin("corrupt").await;
    assert_eq!(
        srv.req("PATCH", &path(&loc), &corrupt, &[], Some("writer"))
            .await
            .status,
        202
    );
    let upload_id = path(&loc).rsplit('/').next().unwrap().to_owned();
    let pkey = format!("part/{upload_id}/00000000");
    let raw_part = load_upload_val(&recs, &pkey).unwrap();
    let mut incomplete_part: serde_json::Value = serde_json::from_slice(&raw_part).unwrap();
    incomplete_part.as_object_mut().unwrap().remove("sha256");
    incomplete_part
        .as_object_mut()
        .unwrap()
        .remove("object_version");
    save_upload_val(&recs, &pkey, &serde_json::to_vec(&incomplete_part).unwrap());

    let before = ctr.clones.load(Ordering::Relaxed);
    let reads_before = ctr.read_calls.load(Ordering::Relaxed);
    let d = digest(&corrupt);
    assert_eq!(srv.put(&param(&loc, "digest", &d), &[]).await.status, 500);
    assert_eq!(ctr.clones.load(Ordering::Relaxed), before);
    assert_eq!(ctr.read_calls.load(Ordering::Relaxed), reads_before);
    assert_eq!(
        srv.head(&format!("/v2/corrupt/blobs/{d}")).await.status,
        404
    );
    srv.stop().await;
}

#[tokio::test]
async fn verified_clone_zero_redownload_and_version_tamper_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("clone_fast.img");
    let p = pool(&img);
    let (srv, objs, _recs, ctr) = start_clone(&p, mem_tables(), false).await;

    // 1. Single-part inline upload (<= 128 KiB inline spool threshold) clones with 0 get_range calls.
    let small = pattern(64 * 1024, 31);
    let small_digest = digest(&small);
    let loc = srv.begin("fast-inline").await;
    assert_eq!(srv.patch(&loc, &small, None).await.status, 202);
    let res = srv.put(&param(&loc, "digest", &small_digest), &[]).await;
    assert_eq!(res.status, 201);
    assert_eq!(
        (
            ctr.clones.load(Ordering::Relaxed),
            ctr.read_calls.load(Ordering::Relaxed),
            ctr.reads.load(Ordering::Relaxed),
        ),
        (1, 0, 0)
    );
    assert_eq!(srv.get(&path(&res.location())).await.body, small);

    // 2. Single-part streamed upload (> 128 KiB inline threshold, < 256 KiB CDC threshold)
    // computes streaming SHA-256 on ingress and clones with 0 get_range calls.
    let streamed = pattern(192 * 1024, 47);
    let streamed_digest = digest(&streamed);
    let loc = srv.begin("fast-stream").await;
    let res = srv
        .put(&param(&loc, "digest", &streamed_digest), &streamed)
        .await;
    assert_eq!(res.status, 201);
    assert_eq!(
        (
            ctr.clones.load(Ordering::Relaxed),
            ctr.read_calls.load(Ordering::Relaxed),
            ctr.reads.load(Ordering::Relaxed),
        ),
        (2, 0, 0)
    );
    assert_eq!(srv.get(&path(&res.location())).await.body, streamed);

    // 3. Mismatched digest on streamed upload returns 400 DIGEST_INVALID with 0 get_range calls.
    let loc = srv.begin("bad-stream").await;
    let bad = srv
        .put(&param(&loc, "digest", &digest(b"mismatch")), &streamed)
        .await;
    assert_eq!(bad.status, 400);
    assert_eq!(bad.error_code(), "DIGEST_INVALID");
    assert_eq!(
        (
            ctr.clones.load(Ordering::Relaxed),
            ctr.read_calls.load(Ordering::Relaxed),
            ctr.reads.load(Ordering::Relaxed),
        ),
        (2, 0, 0)
    );
    assert_eq!(srv.del(&path(&loc)).await.status, 204);

    // 4. Tampered object version between upload and finish triggers fallback get_range
    // verification and fails closed with 400 DIGEST_INVALID (never cloning tampered bytes).
    let original = pattern(64 * 1024, 73);
    let tampered = pattern(64 * 1024, 74);
    let orig_digest = digest(&original);
    let loc = srv.begin("tampered").await;
    assert_eq!(srv.patch(&loc, &original, None).await.status, 202);
    let staged = objs
        .list_objects(DATASET, "upload-data/", None, 128)
        .unwrap()
        .objects
        .pop()
        .unwrap();
    let replaced = objs
        .put_object_bytes(DATASET, &staged.key, &tampered, ObjectCondition::Any, &[])
        .unwrap()
        .into_info();
    assert_ne!(replaced.version, staged.version);
    assert_eq!(replaced.size, staged.size);

    let res = srv.put(&param(&loc, "digest", &orig_digest), &[]).await;
    assert_eq!(res.status, 400);
    assert_eq!(res.error_code(), "DIGEST_INVALID");
    assert_eq!(
        (
            ctr.clones.load(Ordering::Relaxed),
            ctr.read_calls.load(Ordering::Relaxed),
            ctr.reads.load(Ordering::Relaxed),
        ),
        (2, 1, original.len() as u64)
    );
    assert_eq!(
        srv.head(&format!("/v2/tampered/blobs/{orig_digest}"))
            .await
            .status,
        404
    );
    assert_eq!(srv.del(&path(&loc)).await.status, 204);
    srv.stop().await;
}

#[tokio::test]
async fn multi_chunk_patch_compose_reads_zero_payload_bytes_and_rejects_bad_digest() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("compose.img");
    let p = pool(&img);
    let (srv, _objs, _recs, ctr) = start_clone(&p, mem_tables(), false).await;

    let chunk1 = pattern(70 * 1024, 11);
    let chunk2 = pattern(55 * 1024, 29);
    let mut full = chunk1.clone();
    full.extend_from_slice(&chunk2);
    let full_digest = digest(&full);

    // 1. Mismatched digest on multi-chunk PATCH upload fails closed with 0 clones and 0 get_range reads.
    let bad_loc = srv.begin("compose-bad").await;
    let r1 = format!("0-{}", chunk1.len() - 1);
    let r2 = format!("{}-{}", chunk1.len(), full.len() - 1);
    assert_eq!(srv.patch(&bad_loc, &chunk1, Some(&r1)).await.status, 202);
    assert_eq!(srv.patch(&bad_loc, &chunk2, Some(&r2)).await.status, 202);
    let bad = srv
        .put(&param(&bad_loc, "digest", &digest(b"wrong")), &[])
        .await;
    assert_eq!(bad.status, 400);
    assert_eq!(bad.error_code(), "DIGEST_INVALID");
    assert_eq!(
        (
            ctr.clones.load(Ordering::Relaxed),
            ctr.read_calls.load(Ordering::Relaxed),
            ctr.reads.load(Ordering::Relaxed),
        ),
        (0, 0, 0)
    );
    assert_eq!(srv.del(&path(&bad_loc)).await.status, 204);

    // 2. Valid multi-chunk PATCH upload composes manifest with 0 get_range reads and exact GET bytes.
    let loc = srv.begin("compose-ok").await;
    assert_eq!(srv.patch(&loc, &chunk1, Some(&r1)).await.status, 202);
    assert_eq!(srv.patch(&loc, &chunk2, Some(&r2)).await.status, 202);
    let res = srv.put(&param(&loc, "digest", &full_digest), &[]).await;
    assert_eq!(res.status, 201);
    assert_eq!(
        (
            ctr.clones.load(Ordering::Relaxed),
            ctr.read_calls.load(Ordering::Relaxed),
            ctr.reads.load(Ordering::Relaxed),
        ),
        (1, 0, 0)
    );
    assert_eq!(srv.get(&path(&res.location())).await.body, full);

    // 3. Mixed Inline + Object (> 128 KiB) multi-part upload advances sha256_state on every chunk
    //    and composes with 0 get_range reads.
    let inline_chunk = pattern(64 * 1024, 53);
    let obj_chunk1 = pattern(192 * 1024, 61);
    let obj_chunk2 = pattern(192 * 1024, 79);
    let mut mixed = Vec::new();
    mixed.extend_from_slice(&inline_chunk);
    mixed.extend_from_slice(&obj_chunk1);
    mixed.extend_from_slice(&obj_chunk2);
    let mixed_digest = digest(&mixed);

    let mixed_loc = srv.begin("compose-mixed").await;
    let r_a = format!("0-{}", inline_chunk.len() - 1);
    let off_b = inline_chunk.len();
    let r_b = format!("{off_b}-{}", off_b + obj_chunk1.len() - 1);
    let off_c = off_b + obj_chunk1.len();
    let r_c = format!("{off_c}-{}", mixed.len() - 1);
    assert_eq!(
        srv.patch(&mixed_loc, &inline_chunk, Some(&r_a))
            .await
            .status,
        202
    );
    assert_eq!(
        srv.patch(&mixed_loc, &obj_chunk1, Some(&r_b)).await.status,
        202
    );
    assert_eq!(
        srv.patch(&mixed_loc, &obj_chunk2, Some(&r_c)).await.status,
        202
    );
    let clones_before = ctr.clones.load(Ordering::Relaxed);
    let reads_before = ctr.read_calls.load(Ordering::Relaxed);
    let mixed_res = srv
        .put(&param(&mixed_loc, "digest", &mixed_digest), &[])
        .await;
    assert_eq!(mixed_res.status, 201);
    assert_eq!(ctr.clones.load(Ordering::Relaxed), clones_before + 1);
    assert_eq!(ctr.read_calls.load(Ordering::Relaxed), reads_before);
    assert_eq!(srv.get(&path(&mixed_res.location())).await.body, mixed);
    srv.stop().await;
}

#[tokio::test]
async fn concurrent_patch_appends_across_repos_batch_control_cas() {
    #[derive(Default)]
    struct CountingTables {
        inner: MemTable,
        control_applies: AtomicUsize,
    }
    impl contracts::test_support::TestTablePort for CountingTables {
        fn delegate(&self) -> Option<&dyn contracts::table::TablePort> {
            Some(&self.inner)
        }
        fn update_item(&self, req: &UpdateItemReq) -> Result<UpdateItemResp> {
            if matches!(&req.key.pk, KeyScalar::String(k) if k.starts_with("quota#")) {
                self.control_applies.fetch_add(1, Ordering::Relaxed);
            }
            self.inner.update_item(req)
        }
    }
    contracts::test_support::impl_table_port!(CountingTables);
    impl PartitionDirectoryPort for CountingTables {
        fn get_table_schema(&self, table_id: TableId) -> Result<TableSchema> {
            self.inner.get_table_schema(table_id)
        }
        fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
            self.inner.get_table_schema_by_name(name)
        }
        fn get_directory(&self, table_id: TableId) -> Result<PartitionDirectorySnapshot> {
            self.inner.get_directory(table_id)
        }
        fn route_key(&self, table_id: TableId, pk_bytes: &[u8]) -> Result<PartitionRange> {
            self.inner.route_key(table_id, pk_bytes)
        }
        fn is_platform_managed_table(&self, table_id: TableId) -> Option<bool> {
            self.inner.is_platform_managed_table(table_id)
        }
    }
    impl PlatformTableEnsurePort for CountingTables {
        fn ensure_platform_tables(
            &self,
            req: &EnsurePlatformTablesRequest,
        ) -> Result<EnsurePlatformTablesReply> {
            self.inner.ensure_platform_tables(req)
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let p = pool(&dir.path().join("spool-cas.img"));
    let objs: Arc<dyn ObjectService> = Arc::new(HookObjects::new(
        p.tenant_protocol_objects("spool-cas-blobs").unwrap(),
    ));
    let recs = Arc::new(CountingTables::default());
    let client = PlatformTableClient::from_unified(Arc::clone(&recs));
    let srv = Running::with_stores(objs, client.clone(), |_| {}).await;

    let mut uploads = Vec::new();
    for i in 0..8u64 {
        let loc = srv.begin(&format!("repo-{i}")).await;
        let body = pattern(256 * 1024, 100 + i);
        uploads.push((i, loc, body));
    }
    let baseline_control_applies = recs.control_applies.load(Ordering::Relaxed);

    let mut patch_futs = Vec::new();
    let addr = srv.address;
    for (i, loc, body) in &uploads {
        let loc = loc.clone();
        let body = body.clone();
        patch_futs.push(async move {
            for c in 0..4usize {
                let start = c * 64 * 1024;
                let end = start + 64 * 1024;
                let range = format!("{start}-{}", end - 1);
                let res = call(
                    addr,
                    "PATCH",
                    &loc,
                    &body[start..end],
                    &[("content-range", &range)],
                    Some("writer"),
                )
                .await;
                assert_eq!(res.status, 202, "repo-{i} chunk {c} failed");
            }
        });
    }
    futures_util::future::join_all(patch_futs).await;

    let patch_control_applies =
        recs.control_applies.load(Ordering::Relaxed) - baseline_control_applies;
    assert!(
        patch_control_applies <= 2,
        "expected batched spool lease to issue <= 2 control CAS ops across 32 PATCH chunks, got {patch_control_applies}"
    );

    for (_i, loc, body) in &uploads {
        let d = digest(body);
        let res = srv.put(&param(loc, "digest", &d), &[]).await;
        assert_eq!(res.status, 201);
        assert_eq!(srv.get(&path(&res.location())).await.body, *body);
    }

    srv.stop().await;
    assert_eq!(ctl(&client), (0, 0));
}
