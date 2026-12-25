//! Wave 16B Item 16-7 multi-shard (`K = 4`) E2E tests for `AgentAutoRagRpc`:
//! - Pre-`CreateTable` -> `CreateTable` (on non-authority shard) -> indexing (`0` DLQ failures)
//! - Re-upsert after `CreateTable` (`0` duplicate policies across all 4 shards)
//! - `O(1)` in-memory bucket-prefix short-circuit on non-matching `CloudEvent`s (`0` shard scans)
//! - Restart persistence across all 4 shards.

use contracts::{
    auto_rag::{
        CreateAutoRagPolicyReq,
        rpc::{AutoRagRpcReq, AutoRagRpcResp},
    },
    events::{CloudEvent, EventSeverity},
    slab::SlabPort,
    table::{AttributeValue, KeyCondition, QueryReq, TableId, TableName, TablePort, TableSpec},
};
use gamja_agent::{
    runtime::microstore_routing::MicroStoreTableRouter,
    table_runtime::{AgentAutoRagRpc, AutoRagObjectReader, TableRuntimeConfig},
};
use model::{DatasetId, Error, Result};
use parking_lot::RwLock;
use placement::MediaClass;
use pool::{DiskSpec, MicroStoreConfig, MicroStoreRouter};
use std::{collections::HashMap, path::Path, sync::Arc};
use table::auto_rag::default_rag_table_schema;
use transport::AutoRagRpcHandler;

#[derive(Default)]
struct InMemoryObjectReader {
    objects: RwLock<HashMap<(String, String), Vec<u8>>>,
}

impl InMemoryObjectReader {
    fn put(&self, bucket: &str, key: &str, bytes: &[u8]) {
        self.objects
            .write()
            .insert((bucket.to_owned(), key.to_owned()), bytes.to_vec());
    }
}

impl AutoRagObjectReader for InMemoryObjectReader {
    fn verified_owner(
        &self,
        _: &str,
    ) -> Result<Option<(String, contracts::containers::BucketInstance)>> {
        Ok(Some((
            "team-a".into(),
            contracts::containers::BucketInstance {
                dataset: DatasetId(1),
                revision: 1,
                owner_generation: 7,
            },
        )))
    }
    fn read_object(
        &self,
        bucket: &str,
        key: &str,
        _dataset_hint: Option<DatasetId>,
        max_bytes: u64,
    ) -> Result<Option<Vec<u8>>> {
        let guard = self.objects.read();
        let data = guard
            .get(&(bucket.to_owned(), key.to_owned()))
            .ok_or(Error::NotFound)?;
        if data.len() as u64 > max_bytes {
            return Ok(None);
        }
        Ok(Some(data.clone()))
    }
}

fn open_k4_router(
    root: &Path,
) -> Result<(
    Arc<MicroStoreRouter>,
    Arc<MicroStoreTableRouter>,
    Arc<AgentAutoRagRpc>,
)> {
    let fabric = Arc::new(replication::slab::SlabFabric::open_embedded_image(
        root.join("slabs.img"),
        volume::block_container::MIN_CONTAINER_CAPACITY,
        None,
    )?);
    let slab: Arc<dyn SlabPort> = Arc::clone(&fabric) as Arc<dyn SlabPort>;
    let disks: Vec<DiskSpec> = (0..4)
        .map(|i| DiskSpec {
            disk_id: format!("disk-{i}"),
            control_path: root.join(format!("disk-{i}")),
            devices: Vec::new(),
            media_class: MediaClass::Nvme,
            shards_override: Some(1),
        })
        .collect();
    pool::microstore::create_missing_images(&Default::default(), &disks, 16 << 20)?;
    let router = Arc::new(MicroStoreRouter::open_with_fabric(
        MicroStoreConfig::default(),
        disks,
        Some(fabric),
    )?);
    assert_eq!(router.shards().len(), 4);
    let table_router = Arc::new(MicroStoreTableRouter::new(
        Arc::clone(&router),
        TableRuntimeConfig::default(),
        slab,
        None,
    ));
    let rag_rpc = Arc::new(AgentAutoRagRpc::new(Arc::clone(&table_router)));
    Ok((router, table_router, rag_rpc))
}

/// Creates `spec` through the agent's table catalog (#889) until its assigned id hashes onto a
/// non-primary shard: an id landing on the primary is re-taken by a pad table instead.
fn create_on_non_primary_shard(
    router: &MicroStoreRouter,
    table_router: &MicroStoreTableRouter,
    spec: &TableSpec,
) -> Result<TableId> {
    let primary_id = router.primary_shard().shard_id;
    for pad in 0..64 {
        let tid = table_router.create_table(spec)?.id;
        if router.shard_for_key_healthy(&tid.0.to_be_bytes())?.shard_id != primary_id {
            return Ok(tid);
        }
        table_router.delete_table(tid)?;
        let mut pad_spec = spec.clone();
        pad_spec.name = format!("kb_pad_{pad}");
        table_router.create_table(&pad_spec)?;
    }
    panic!("failed to place a table on a non-primary shard");
}

fn make_put_event(id: &str, bucket: &str, key: &str, ts_ms: u64) -> CloudEvent {
    CloudEvent::new(
        id,
        "gamja/gw-s3",
        "io.gamja.storage.object.put",
        ts_ms,
        format!("{bucket}/{key}"),
        EventSeverity::Info,
        serde_json::json!({"bucket": bucket, "key": key, "etag": format!("etag-{id}")}),
    )
}

#[test]
fn wave16b_autorag_pre_create_table_multishard_zero_dups_short_circuit_and_restart() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let reader = Arc::new(InMemoryObjectReader::default());
    reader.put(
        "kb-docs",
        "guides/consensus.md",
        b"Gamja multi-shard Raft consensus and Auto-RAG canonical authority guide.",
    );
    reader.put(
        "kb-docs",
        "guides/restart.md",
        b"Post-restart Auto-RAG indexing across K=4 MicroStoreShards without split-brain.",
    );

    let (target_tid, saved, mut seeded);
    seeded = Vec::new();
    let rq = |b, t| {
        let s = format!(r#"{{"bucket":"{b}","enabled":false,"target_table":"{t}"}}"#);
        serde_json::from_str::<ar::PutBucketAutoIndexReq>(&s).unwrap()
    };
    use contracts::auto_rag::{self as ar, codec as ac, is_auto_index_table_conflict as tc};
    {
        let (router, table_router, rag_rpc) = open_k4_router(dir.path())?;
        // Attach reader only to the primary authority engine (non-primary shards are not even spawned yet!).
        let auth_rt = table_router.metadata_authority_engine()?;
        let empty = auth_rt.telemetry_snapshot(Default::default());
        assert_eq!(empty, Default::default());
        auth_rt
            .auto_rag()
            .attach_object_reader(Arc::clone(&reader) as Arc<dyn AutoRagObjectReader>);
        let (ast, rag) = (auth_rt.engine().store(), auth_rt.auto_rag());
        let pr = |p: &[u8], s: &str| [p, s.as_bytes()].concat();
        let (pub_pfx, ip) = (ar::AUTO_RAG_PUBLICATION_PREFIX, ar::AUTO_RAG_POLICY_PREFIX);
        let ij = ar::AUTO_RAG_JOB_PREFIX;
        let wr = |k: &[u8], v: Option<&[u8]>| {
            let op = v.map_or(volume::KvOp::Delete(k), |b| volume::KvOp::Put(k, b));
            ast.commit_kv_ops(&[op], volume::DEFAULT_KV_COMMIT_TIMEOUT)
        };
        wr(&pr(ij, "b-empty"), Some(b"bad"))?;
        let r0 = rag.get_bucket_auto_index("b-empty");
        assert!(matches!(r0, Err(Error::Corruption(_))), "got {r0:?}");
        wr(&pr(ij, "b-empty"), None)?;
        let req_v1: CreateAutoRagPolicyReq = serde_json::from_str(
            r#"{"policy_id":"pol-precreate","source_bucket":"kb-docs","prefix_filter":"guides/","target_table":"kb_chunks","sparse_index_name":"bm25_idx","chunk_tokens":64,"chunk_overlap":8,"sparse_bm25":true,"max_object_bytes":1048576,"enabled":true}"#,
        )
        .unwrap();
        let policy_v1 = req_v1.into_policy(1_700_000_000_000)?;
        rag_rpc.handle(AutoRagRpcReq::UpsertPolicy(policy_v1.clone()))?;

        // 2. Now create `kb_chunks` with a TableId hashed onto a NON-authority shard (shard != 0)!
        let target_spec =
            default_rag_table_schema(TableId(2000), &policy_v1, "root", None, 0)?.into();
        target_tid = create_on_non_primary_shard(&router, &table_router, &target_spec)?;
        assert_eq!(
            table_router
                .get_table_schema_by_name(&TableName::parse("kb_chunks")?)?
                .id,
            target_tid
        );

        // 3. Deliver matching S3 CloudEvent and drain -> MUST index directly onto target_tid's
        //    non-authority shard with ZERO DLQ failures!
        rag_rpc.handle(AutoRagRpcReq::EnqueueEvent {
            event: make_put_event("evt-1", "kb-docs", "guides/consensus.md", 1_700_000_001_000),
            dataset_hint_id: None,
        })?;
        let drained = match rag_rpc.handle(AutoRagRpcReq::DrainNow)? {
            AutoRagRpcResp::Drained(n) => n,
            other => panic!("unexpected drain resp: {other:?}"),
        };
        assert_eq!(drained, 1);

        let dlq = match rag_rpc.handle(AutoRagRpcReq::ListPolicyDlq {
            policy_id: "pol-precreate".into(),
            limit: None,
            after: None,
        })? {
            AutoRagRpcResp::PolicyDlq(reply) => reply.page.entries,
            other => panic!("unexpected dlq resp: {other:?}"),
        };
        assert!(
            dlq.is_empty(),
            "cross-shard Auto-RAG must have 0 DLQ failures, got {dlq:?}"
        );

        let status = match rag_rpc.handle(AutoRagRpcReq::GetStatus {
            policy_id: "pol-precreate".into(),
        })? {
            AutoRagRpcResp::Status(Some(s)) => s,
            other => panic!("unexpected status resp: {other:?}"),
        };
        assert_eq!(status.stats.indexed_objects, 1);
        assert!(status.stats.indexed_chunks >= 1);

        // Verify chunks actually landed on `target_tid`'s owning shard!
        let q = table_router.query(&QueryReq {
            table_id: target_tid,
            index_name: None,
            key_condition: KeyCondition {
                expression: "pk = :pk".into(),
                expr_attr_names: Default::default(),
                expr_attr_values: [(
                    ":pk".into(),
                    AttributeValue::S(table::auto_rag::object_partition_key(
                        "kb-docs",
                        "guides/consensus.md",
                    )),
                )]
                .into_iter()
                .collect(),
            },
            filter: None,
            selection: Default::default(),
            expr_attr_names: Default::default(),
            consistent_read: true,
            scan_index_forward: true,
            limit: 16,
            exclusive_start_key: None,
        })?;
        assert!(!q.items.is_empty());

        // 4. Re-upsert the SAME policy AFTER CreateTable -> ZERO duplicate policies across all 4 shards!
        let mut policy_v2 = policy_v1.clone();
        policy_v2.chunk_tokens = 128;
        rag_rpc.handle(AutoRagRpcReq::UpsertPolicy(policy_v2))?;

        let listed = match rag_rpc.handle(AutoRagRpcReq::ListPolicies)? {
            AutoRagRpcResp::Policies(p) => p,
            other => panic!("unexpected list resp: {other:?}"),
        };
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].chunk_tokens, 128);

        // Inspect EVERY shard directly: total persisted policy records across all 4 shards MUST be 1!
        let mut total_across_all_shards = 0usize;
        for rt in table_router.all_shard_engines()? {
            total_across_all_shards += rt.auto_rag().list_policies()?.len();
        }
        assert_eq!(
            total_across_all_shards, 1,
            "re-upsert after CreateTable must produce 0 duplicate policies across K=4 shards"
        );

        // 5. O(1) non-matching CloudEvent short-circuit: 0 matcher refreshes, 0 enqueues!
        let refreshes_before = rag_rpc.matcher_refresh_count();
        let short_before = rag_rpc.event_short_circuit_count();
        let qstats_before = match rag_rpc.handle(AutoRagRpcReq::QueueStats)? {
            AutoRagRpcResp::QueueStats(s) => s,
            other => panic!("unexpected queue stats: {other:?}"),
        };
        for i in 0..10 {
            // Unmatched bucket
            rag_rpc.handle(AutoRagRpcReq::EnqueueEvent {
                event: make_put_event(
                    &format!("miss-b-{i}"),
                    "unrelated-bucket",
                    "guides/foo.md",
                    1_700_000_002_000 + i,
                ),
                dataset_hint_id: None,
            })?;
            // Matched bucket, unmatched prefix
            rag_rpc.handle(AutoRagRpcReq::EnqueueEvent {
                event: make_put_event(
                    &format!("miss-p-{i}"),
                    "kb-docs",
                    "raw-logs/foo.log",
                    1_700_000_003_000 + i,
                ),
                dataset_hint_id: None,
            })?;
        }
        assert_eq!(
            rag_rpc.event_short_circuit_count() - short_before,
            20,
            "all 20 non-matching events must short-circuit in O(1)"
        );
        assert_eq!(
            rag_rpc.matcher_refresh_count(),
            refreshes_before,
            "O(1) short-circuit must trigger 0 matcher refreshes / shard scans"
        );
        let qstats_after = match rag_rpc.handle(AutoRagRpcReq::QueueStats)? {
            AutoRagRpcResp::QueueStats(s) => s,
            other => panic!("unexpected queue stats: {other:?}"),
        };
        assert_eq!(qstats_after.enqueued_total, qstats_before.enqueued_total);

        // Verify routed adapters: notification hook, timing deltas, fences.
        use contracts::table::{PlatformTableClient, TableScanPort, VectorSearchPort};
        use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
        let nt = PlatformTableClient::from_unified(Arc::clone(&table_router))
            .ensure_table(&contracts::table::platform_specs::s3_notifications_spec())?
            .get();
        let hooks = Arc::new(AtomicU64::new(0));
        let h = Arc::clone(&hooks);
        table_router.attach_s3_notifications_hook(Arc::new(move || _ = h.fetch_add(1, Relaxed)));
        let (rt, t) = (table_router.engine_for_table(target_tid)?, target_tid.get());
        let (o, v) = (&rt.metrics().ops, &rt.metrics().vector_query);
        let c = [
            &o.read_ops_total,
            &o.write_ops_total,
            &v.queries_total,
            &v.oversample_sum,
            &v.nprobe_sum,
            &o.errors_total,
        ];
        let s0 = c.map(|a| a.load(Relaxed));
        fn j<T: serde::de::DeserializeOwned>(s: String) -> T {
            serde_json::from_str(&s).unwrap()
        }
        let g = |id| {
            j(format!(
                r#"{{"table_id":{id},"key":{{"pk":{{"String":"x"}}}},"consistent_read":true,"expr_attr_names":{{}}}}"#
            ))
        };
        let p = |id| {
            j(format!(
                r#"{{"table_id":{id},"item":{{"pk":{{"S":"x"}}}},"return_values":"None"}}"#
            ))
        };
        let _ = (
            table_router.put_item(&p(nt))?,
            table_router.get_item(&g(nt))?,
        );
        let _ = (table_router.get_item(&g(t)), table_router.put_item(&p(t)));
        table_router.scan(&j(format!(
            r#"{{"table_id":{t},"consistent_read":true,"segment":0,"total_segments":1,"limit":4}}"#
        )))?;
        assert_eq!(table_router.table_metrics(target_tid)?.table_id, target_tid);
        let f = TablePort::with_schema_fences(&*table_router, &[(target_tid, u64::MAX)]).unwrap();
        assert!(matches!(f.get_item(&g(t)), Err(Error::Conflict(_))));
        assert_eq!(hooks.load(Relaxed), 1);
        let _ = table_router.vector_query(&j(format!(r#"{{"table_id":{t},"index_name":"no_idx","vector":[1.0],"top_k":1,"nprobe":3,"oversample":2,"consistent_read":false,"include_vector":false}}"#)));
        let _ = table_router.hybrid_query(&j(format!(
            r#"{{"table_id":{t},"dense_index":"no_idx","dense_vector":[1.0],"nprobe":4,"top_k":1}}"#
        )));
        let _ = table_router.multi_vector_query(&j(format!(
            r#"{{"table_id":{t},"index_name":"no_idx","query_vectors":[[1.0]],"top_k":1}}"#
        )));
        assert_eq!(
            std::array::from_fn(|i| c[i].load(Relaxed) - s0[i]),
            [4, 1, 3, 2, 7, 6]
        );
        // Consistent per-shard inventory (#4110): out-of-order publish, failures, recovery, overlap.
        use contracts::table::TableMetricsSnapshot as Tm;
        use table::{engine::codec::VecIndexManifest as Vm, keys};
        let (vid, mut vp, eng, met) = (TableId(9000), policy_v1.clone(), rt.engine(), rt.metrics());
        vp.target_table = "kb_vec_inv".into();
        (vp.provider_id, vp.provider_dims) = (Some("p".into()), Some(4));
        eng.create_table(&default_rag_table_schema(
            vid,
            &vp,
            "root",
            Some(contracts::Ulid::try_new().unwrap().to_string()),
            0,
        )?)?;
        let st = eng.store();
        let raw = |k: &[u8], v: Option<&[u8]>| -> Result<()> {
            let mut tx = st.begin_write()?;
            match v {
                Some(b) => tx.put(k, b)?,
                None => tx.delete(k)?,
            }
            tx.commit().map(|_| ())
        };
        let sum = |ts: &[Tm]| {
            let (mut i, mut b, mut c) = (0, 0, 0);
            for x in ts {
                i += x.item_count;
                b += x.total_bytes;
                c += x.cdc_events_pending;
            }
            [i, b, c]
        };
        let put = |i: u32| {
            j(format!(
                r#"{{"table_id":{vid},"item":{{"pk":{{"S":"k{i}"}},"sk":{{"S":"0"}},"body":{{"S":"v{i}"}}}},"return_values":"None"}}"#
            ))
        };
        let idx = keys::deterministic_index_id(vp.effective_vector_index_name());
        let mut m = Vm::default();
        (m.list_count, m.total_bytes) = (1, 128);
        let (mk, mv) = (Vm::meta_key(vid, idx)?, m.encode());
        raw(&mk, Some(&mv))?;
        let ck = keys::meta_key(target_tid, b"counters")?;
        let pk = keys::global_meta_key(b"ddl/pending/p")?;
        let cv = st.get(&ck)?.unwrap();
        let inv_a = met.capture_inventory(eng)?;
        let a_items = inv_a.items_total;
        eng.put_item(&put(0))?;
        let inv_b = met.capture_inventory(eng)?;
        let sb = st.snapshot()?;
        let pb = met.publish_inventory(Ok(inv_b));
        let pa = met.publish_inventory(Ok(inv_a));
        assert_eq!(pa, pb);
        let schemas = eng.list_tables_from_snap(&sb)?;
        assert_eq!(pa.tables.len(), schemas.len());
        for (g, sc) in pa.tables.iter().zip(&schemas) {
            let (mut g, mut m) = (*g, eng.table_metrics_from_snap(&sb, sc.id)?);
            (g.captured_at_ms, m.captured_at_ms) = (0, 0);
            assert_eq!(g, m);
        }
        let bs = sum(&pa.tables);
        assert_eq!(bs[0], a_items + 1);
        assert_eq!([pa.items_total, pa.total_bytes, pa.cdc_events_pending], bs);
        assert_eq!((pa.vector_segments, pa.vector_segment_bytes), (1, 128));
        let chk = || {
            let s = rt.telemetry_snapshot(Default::default());
            assert_eq!((s.vector_segments, s.vector_segment_bytes), (1, 128));
            let t = sum(&s.tables);
            assert_eq!(t, [s.items_total, s.total_bytes, s.cdc_events_pending]);
            t
        };
        raw(&ck, None)?;
        assert_eq!(chk(), bs);
        raw(&ck, Some(&cv))?;
        eng.put_item(&put(1))?;
        raw(&mk, Some(b"bad"))?;
        assert_eq!(chk(), bs);
        raw(&mk, Some(&mv))?;
        let rec = chk();
        assert_eq!(rec[0], bs[0] + 1);
        raw(&pk, Some(b"1"))?;
        assert_eq!(chk(), rec);
        raw(&pk, None)?;
        let bar = std::sync::Barrier::new(3);
        let run = |t: u8| {
            bar.wait();
            for i in 2..26 {
                match t {
                    0 => drop(eng.put_item(&put(i)).unwrap()),
                    1 => met.refresh_inventory(eng),
                    _ => drop(chk()),
                }
            }
        };
        std::thread::scope(|s| (0..3).for_each(|t| _ = s.spawn(move || run(t))));
        eng.delete_table(vid)?;
        // Bounded bucket status & ownership snapshot contract (#4160).
        let bp = rag.get_policy("pol-precreate")?.unwrap();
        let mp = |id: &str, b: &str, t: &str| {
            let mut p = bp.clone();
            (p.policy_id, p.source_bucket, p.target_table) = (id.into(), b.into(), t.into());
            ac::encode_policy(&p).unwrap()
        };
        let mj = |b: &str, id: &str, t: &str, tid: u64| {
            let f = r#""active_generation":0,"owned":true,"activated_at":1,"active_provider_fingerprint":"","backfill_done":true,"backfill_indexed":0,"backfill_pending":0,"backfill_failed":0,"retiring_generations":[],"updated_at_ms":1"#;
            let s = format!(
                r#"{{"bucket":"{b}","policy_id":"{id}","target_table":"{t}","active_table_id":{tid},{f}}}"#
            );
            ac::encode_bucket_job(&j(s)).unwrap()
        };
        let mut sd = |k: Vec<u8>, v: Vec<u8>| (wr(&k, Some(&v)), seeded.push(k)).0;
        for i in 0..18 {
            let (id, b) = (format!("bucket.s{i:02}"), format!("s{i:02}"));
            sd(pr(ip, &id), mp(&id, &b, "shared_tbl"))?;
            sd(pr(ij, &b), mj(&b, &id, "shared_tbl", 77))?;
            sd(pr(pub_pfx, &format!("policy/{id}/stack")), b"1".into())?;
        }
        sd(pr(ip, "z-sib"), mp("z-sib", "b-own", "tz"))?;
        sd(pr(ip, "a-sib"), mp("a-sib", "b-own", "ta"))?;
        sd(pr(ip, "zz-pol"), mp("zz-pol", "other", "shared_tbl"))?;
        let zj = mj("zz-job", "bucket.zz-job", "job_tbl", 77);
        sd(pr(ij, "zz-job"), zj)?;
        let e0 = rag.get_bucket_auto_index("b-empty")?;
        assert!(!e0.enabled && e0.revision == 0 && e0.other_policies.is_empty());
        let put = |b, t| rag.put_bucket_auto_index(&rq(b, t));
        assert!(put("b-chk", "shared_tbl").is_err_and(|e| tc(&e)));
        assert!(put("b-chk", "job_tbl").is_err_and(|e| tc(&e)));
        assert_eq!(put("b-own", "own_tbl")?.other_policies, ["a-sib", "z-sib"]);
        let mut op = policy_v1.clone();
        op.target_table = "own_tbl".into();
        let sc = default_rag_table_schema(TableId(3000), &op, "root", None, 0)?.into();
        let oid = table_router.create_table(&sc)?.id.get();
        let oj = mj("b-own", "bucket.b-own", "own_tbl", oid);
        wr(&pr(ij, "b-own"), Some(&oj))?;
        assert_eq!(put("b-own", "own_tbl")?.other_policies, ["a-sib", "z-sib"]);
        saved = serde_json::to_vec(&rag.get_bucket_auto_index("b-own")?).unwrap();
        let w = table::auto_rag::AutoRagWorker::zero_egress(auth_rt.engine().clone());
        let (all_p, all_j) = (w.list_policies()?, w.list_bucket_jobs()?);
        let p_ids: Vec<_> = all_p.iter().map(|x| x.policy_id.as_str()).collect();
        let j_ids: Vec<_> = all_j.iter().map(|x| x.bucket.as_str()).collect();
        assert_eq!(
            p_ids,
            ["a-sib", "bucket.b-own", "pol-precreate", "z-sib", "zz-pol"]
        );
        assert_eq!(j_ids, ["b-own", "zz-job"]);
        let ms = volume::tree::MAX_SCAN;
        for lim in [0, 1, 16, ms, ms + 5] {
            if lim == 0 {
                let p0 = w.list_policies_page(Some(b"cur"), 0)?;
                let j0 = w.list_bucket_jobs_page(Some(b"cur"), 0)?;
                assert_eq!((p0.raw_scanned, p0.next_after), (0, Some(b"cur".to_vec())));
                assert_eq!((j0.raw_scanned, j0.next_after), (0, Some(b"cur".to_vec())));
                continue;
            }
            let (mut ap, mut aj, mut gp, mut gj) = (None, None, vec![], vec![]);
            while {
                let pg = w.list_policies_page(ap.as_deref(), lim)?;
                assert!(pg.raw_scanned <= lim.min(ms));
                gp.extend(pg.entries.into_iter().map(|(_, v)| v));
                ap = pg.next_after;
                ap.is_some()
            } {}
            while {
                let pg = w.list_bucket_jobs_page(aj.as_deref(), lim)?;
                assert!(pg.raw_scanned <= lim.min(ms));
                gj.extend(pg.entries.into_iter().map(|(_, v)| v));
                aj = pg.next_after;
                aj.is_some()
            } {}
            assert_eq!((gp, gj), (all_p.clone(), all_j.clone()));
        }
        let hp = w.list_policies_page(Some(&pr(ip, "bucket.b-own")), 16)?;
        let hj = w.list_bucket_jobs_page(Some(&pr(ij, "b-own")), 16)?;
        assert_eq!((hp.entries, hp.raw_scanned), (vec![], 16));
        assert_eq!(hp.next_after, Some(pr(ip, "bucket.s15")));
        assert_eq!((hj.entries, hj.raw_scanned), (vec![], 16));
        assert_eq!(hj.next_after, Some(pr(ij, "s15")));
        for bad in [pr(ip, "zzz-bad"), pr(ij, "zzz-bad")] {
            wr(&bad, Some(b"bad"))?;
            let st_k = pr(pub_pfx, "policy/bucket.zzz-bad/stack");
            wr(&st_k, Some(b"1"))?;
            let (r, e1, e2) = if bad.starts_with(ip) {
                (
                    rag.get_bucket_auto_index("b-own").err(),
                    w.list_policies().err(),
                    w.list_policies_page(None, 64).err(),
                )
            } else {
                (
                    None,
                    w.list_bucket_jobs().err(),
                    w.list_bucket_jobs_page(None, 64).err(),
                )
            };
            assert!(r.is_none_or(|x| matches!(x, Error::Corruption(_))));
            assert!(matches!(e1, Some(Error::Corruption(_))));
            assert!(matches!(e2, Some(Error::Corruption(_))));
            wr(&st_k, None)?;
            assert!(matches!(put("b-chk", "ok_tbl"), Err(Error::Corruption(_))));
            wr(&bad, None)?;
        }
        let (fk, jf) = (pr(ip, "bucket.flip"), pr(ij, "flip"));
        let fv = mp("bucket.flip", "flip", "flip_tbl");
        let jv = mj("flip", "bucket.flip", "flip_tbl", 77);
        wr(&jf, Some(&jv))?;
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (sb, tb, pf, jb) = (Arc::clone(ast), Arc::clone(&stop), fk, jf);
        let (pk, jk) = (pf.clone(), jb.clone());
        let fl = std::thread::spawn(move || {
            let pair = [(&jb, &pf, &fv), (&pf, &jb, &jv)];
            for n in (0usize..).take_while(|_| !tb.load(Relaxed)) {
                let (d, p, v) = pair[n & 1];
                let ops = [volume::KvOp::Delete(d), volume::KvOp::Put(p, v)];
                let _ = sb.commit_kv_ops(&ops, volume::DEFAULT_KV_COMMIT_TIMEOUT);
            }
        });
        assert!((0..400).all(|_| put("b-flip", "flip_tbl").as_ref().is_err_and(tc)));
        assert!(
            w.list_policies()?
                .iter()
                .all(|x| !x.policy_id.starts_with("bucket.s"))
        );
        assert!(
            w.list_bucket_jobs()?
                .iter()
                .all(|x| !x.bucket.starts_with('s'))
        );
        stop.store(true, Relaxed);
        fl.join().unwrap();
        let _ = (wr(&pk, None)?, wr(&jk, None)?);
        table_router.shutdown();
    }

    // 6. Restart persistence across all K=4 shards: policy + chunks survive, new event indexes cleanly!
    {
        let (_router, table_router, rag_rpc) = open_k4_router(dir.path())?;
        table_router
            .metadata_authority_engine()?
            .auto_rag()
            .attach_object_reader(Arc::clone(&reader) as Arc<dyn AutoRagObjectReader>);
        let (a, st) = (table_router.metadata_authority_engine()?, &saved);
        let p = |b, t| a.auto_rag().put_bucket_auto_index(&rq(b, t));
        let got = serde_json::to_vec(&a.auto_rag().get_bucket_auto_index("b-own")?).unwrap();
        assert_eq!(&got, st);
        assert!(p("b-chk", "shared_tbl").is_err_and(|e| tc(&e)));
        assert!(p("b-chk", "job_tbl").is_err_and(|e| tc(&e)));
        assert_eq!(p("b-own", "own_tbl")?.other_policies, ["a-sib", "z-sib"]);
        a.auto_rag().delete_bucket_auto_index("b-own")?;
        let mut tx = a.engine().store().begin_write()?;
        seeded.iter().try_for_each(|k| tx.delete(k))?;
        tx.commit()?;

        let listed = match rag_rpc.handle(AutoRagRpcReq::ListPolicies)? {
            AutoRagRpcResp::Policies(p) => p,
            other => panic!("unexpected list resp: {other:?}"),
        };
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].chunk_tokens, 128);

        rag_rpc.handle(AutoRagRpcReq::EnqueueEvent {
            event: make_put_event("evt-2", "kb-docs", "guides/restart.md", 1_700_000_010_000),
            dataset_hint_id: None,
        })?;
        let drained = match rag_rpc.handle(AutoRagRpcReq::DrainNow)? {
            AutoRagRpcResp::Drained(n) => n,
            other => panic!("unexpected drain resp: {other:?}"),
        };
        assert_eq!(drained, 1);
        let status = match rag_rpc.handle(AutoRagRpcReq::GetStatus {
            policy_id: "pol-precreate".into(),
        })? {
            AutoRagRpcResp::Status(Some(s)) => s,
            other => panic!("unexpected status resp: {other:?}"),
        };
        assert_eq!(status.stats.indexed_objects, 2);
        assert!(status.dlq_entries.is_empty());

        // Weak shutdown fails closed with exact error before cleanup.
        let (auth, shards) = (
            table_router.metadata_authority_engine()?,
            table_router.all_shard_engines()?,
        );
        assert!(table_router.get_table_schema(target_tid).is_ok());
        drop((rag_rpc, table_router));
        auth.auto_rag().process_outbox_event(make_put_event(
            "evt-shut",
            "kb-docs",
            "guides/consensus.md",
            1_700_000_011_000,
        ))?;
        assert!(
            auth.auto_rag()
                .list_dlq(Some("pol-precreate"), 4, None)?
                .entries
                .iter()
                .any(|e| e.error.contains("shutting down"))
        );
        auth.auto_rag().delete_policy("pol-precreate")?;
        assert_eq!(
            shards.iter().try_fold(0usize, |n, rt| Ok::<_, Error>(
                n + rt.auto_rag().list_policies()?.len()
            ))?,
            0
        );
        auth.auto_rag().detach_runtime_handles();
    }
    Ok(())
}

fn indexed_rows(
    table_router: &MicroStoreTableRouter,
    table_id: TableId,
    bucket: &str,
    key: &str,
) -> Result<Vec<contracts::table::Item>> {
    let q = table_router.query(&QueryReq {
        table_id,
        index_name: None,
        key_condition: KeyCondition {
            expression: "pk = :pk".into(),
            expr_attr_names: Default::default(),
            expr_attr_values: [(
                ":pk".into(),
                AttributeValue::S(table::auto_rag::object_partition_key(bucket, key)),
            )]
            .into_iter()
            .collect(),
        },
        filter: None,
        selection: Default::default(),
        expr_attr_names: Default::default(),
        consistent_read: true,
        scan_index_forward: true,
        limit: 32,
        exclusive_start_key: None,
    })?;
    Ok(q.items)
}

mod durability {
    use super::*;
    use table::auto_rag::SourceAuthority;

    const LOST_CONFIRMATION: i32 = 74;

    type HeadHook = Arc<dyn Fn(&str) + Send + Sync>;
    struct Source {
        dataset: DatasetId,
        object: Option<(u64, Vec<u8>)>,
        fail_read: bool,
        fail_key: Option<String>,
        heads: usize,
        replace_after_check: Option<(u64, Vec<u8>)>,
        stop_before_ack: bool,
        on_head: Option<HeadHook>,
    }

    struct Reader(RwLock<Source>);

    impl AutoRagObjectReader for Reader {
        fn verified_owner(
            &self,
            _: &str,
        ) -> Result<Option<(String, contracts::containers::BucketInstance)>> {
            Ok(Some((
                "team-a".into(),
                contracts::containers::BucketInstance {
                    // Ownership remains pinned while the underlying object route changes.
                    dataset: DatasetId(42),
                    revision: 1,
                    owner_generation: 7,
                },
            )))
        }
        fn authority(self: Arc<Self>) -> Option<Arc<dyn SourceAuthority>> {
            Some(self)
        }
        fn read_object(
            &self,
            _: &str,
            _: &str,
            _: Option<DatasetId>,
            _: u64,
        ) -> Result<Option<Vec<u8>>> {
            panic!("unversioned read")
        }
    }

    impl SourceAuthority for Reader {
        fn dataset(&self, _: &str) -> Result<DatasetId> {
            Ok(self.0.read().dataset)
        }

        fn head(&self, dataset: DatasetId, key: &str) -> Result<Option<model::ObjectInfo>> {
            let mut s = self.0.write();
            s.heads += 1;
            if s.heads == 3 && s.stop_before_ack {
                // The third HEAD runs after the target CAS, before acknowledgement.
                std::process::exit(LOST_CONFIRMATION);
            }
            let Some((inode, body)) = &s.object else {
                return Ok(None);
            };
            let info = model::ObjectInfo::from_file(
                dataset,
                key.into(),
                model::FileReference {
                    export_id: [1; 16],
                    inode: *inode,
                    generation: 1,
                    change: 1,
                },
                body.len() as u64,
                None,
                vec![],
                None,
            )?;
            if s.heads == 2
                && let Some(new) = s.replace_after_check.take()
            {
                s.object = Some(new);
            }
            let hook = s.on_head.clone();
            drop(s);
            if let Some(h) = hook {
                h(key);
            }
            Ok(Some(info))
        }

        fn read(&self, info: &model::ObjectInfo) -> Result<(Vec<u8>, String, Option<String>)> {
            let s = self.0.read();
            if s.fail_read || s.fail_key.as_deref() == Some(info.key.as_str()) {
                return Err(Error::backend_message(format!(
                    "temporary range failure {}",
                    "x".repeat(usize::from(info.key == "fruit/ledger.txt") * 5000)
                )));
            }
            let (inode, bytes) = s.object.as_ref().unwrap();
            assert!(
                matches!(&info.reference, model::ObjectReference::File(r) if r.inode == *inode)
            );
            Ok((bytes.clone(), "constant".into(), Some("text/plain".into())))
        }
    }

    fn prove_scan_lease_release_isolated(
        policy: &contracts::auto_rag::AutoRagPolicy,
        schema: &contracts::table::TableSchema,
        k4_store: &volume::Store,
    ) -> Result<()> {
        use contracts::auto_rag::{
            AUTO_RAG_DLQ_PREFIX as DP, AutoRagObjectEvent, DLQ_PAGE_SIZE as N,
        };
        use table::auto_rag::AutoRagWorker;
        let dir = tempfile::tempdir()?;
        let limits = volume::Limits {
            memory_bytes: volume::Limits::min_memory_bytes(),
            cache_bytes: 0,
            max_read_views: 4,
            max_write_waiters: 4,
            max_write_operations: 512,
            max_write_bytes: 1024 * 1024,
            max_result_bytes: 1024 * 1024,
            max_transfer_bytes: 256 * 1024,
        };
        let group = volume::device::Group::create_image(dir.path().join("iso.img"), 64 << 20)?;
        let iso = Arc::new(volume::Store::new(group, limits)?);
        let slab = Arc::new(replication::slab::SlabFabric::open_embedded_container(
            iso.block_container(),
            Some(iso.clone()),
        )?);
        let eng = table::engine::TableEngine::new(iso.clone(), slab);
        eng.create_table(schema)?;
        let reader = Arc::new(Reader(RwLock::new(Source {
            dataset: DatasetId(42),
            object: Some((9, b"tmp".to_vec())),
            fail_read: true,
            fail_key: None,
            heads: 0,
            replace_after_check: None,
            stop_before_ack: false,
            on_head: None,
        })));
        let w = AutoRagWorker::zero_egress(eng)
            .with_source(reader.clone())
            .with_dataset(Some(DatasetId(42)));
        w.upsert_policy(policy)?;
        let pid = &policy.policy_id;
        for i in 0..=N {
            let mut ev =
                make_put_event(&format!("p{i:02}"), "harvest", &format!("fruit/{i:02}"), 0);
            ev.event_type = "io.gamja.storage.object.delete".into();
            w.process_event_for_policy(policy, &AutoRagObjectEvent::from_cloud_event(&ev, None)?)?;
        }
        let used = |s: &volume::Store| s.memory_telemetry().budget.used_bytes;
        let pfx = [DP, pid.as_bytes(), b"/"].concat();
        let entry0 = w.list_dlq(Some(pid), 1, None)?.entries[0].entry_id.clone();
        let key0 = [pfx.as_slice(), entry0.as_bytes()].concat();
        let (_k4_noise, _iso_noise) = (k4_store.reserve_memory(4304)?, iso.reserve_memory(4304)?);
        let idle = used(&iso);
        let _ = k4_store.snapshot()?.get(&key0)?;
        assert_eq!(used(&iso), idle);
        iso.flush_delta_overlay()?;
        // Includes only `_iso_noise` and the single current DLQ record lease (overlay flushed empty).
        let rec = iso.snapshot()?.get(&key0)?.unwrap();
        let want = used(&iso);
        drop(rec);
        let held = iso.snapshot()?.scan_prefix(&pfx, None, N)?;
        assert_ne!(used(&iso), want);
        drop(held);
        let (st, heads) = (iso.clone(), Arc::new(RwLock::new(0usize)));
        let hc = heads.clone();
        reader.0.write().on_head = Some(Arc::new(move |hk| {
            let n = {
                let mut g = hc.write();
                *g += 1;
                *g
            };
            st.flush_delta_overlay().unwrap();
            assert_eq!(used(&st), want, "head #{n} ({hk})");
        }));
        let rep = w.replay_dlq(Some(pid), N + 1)?;
        assert_eq!(*heads.read(), N + 1);
        assert_eq!(
            (rep.attempted, rep.recovered, rep.still_failing),
            (N + 1, 0, N + 1)
        );
        Ok(())
    }

    #[test]
    fn source_replay_survives_promotion_and_reconciles_replacements() -> Result<()> {
        use super::super::replicated_pair::K4ReplicatedAgentPair;
        use table::auto_rag::AutoRagWorker;
        const CHILD: &str = "RAG_SOURCE_CRASH_ROOT";
        let policy = CreateAutoRagPolicyReq {
            policy_id: "source-ledger".into(),
            source_bucket: "harvest".into(),
            prefix_filter: "fruit/".into(),
            target_table: "ledger_chunks".into(),
            vector_index_name: None,
            sparse_index_name: Some("ledger_words".into()),
            chunk_tokens: 128,
            chunk_overlap: 0,
            sparse_bm25: true,
            provider_id: None,
            max_object_bytes: 1 << 20,
            enabled: true,
        }
        .into_policy(1_700_000_000_000)?;
        let pid = &policy.policy_id;
        let reader = Arc::new(Reader(RwLock::new(Source {
            dataset: DatasetId(42),
            object: Some((1, b"old".to_vec())),
            fail_read: true,
            fail_key: None,
            heads: 0,
            replace_after_check: None,
            stop_before_ack: false,
            on_head: None,
        })));
        let key = "fruit/ledger.txt";
        let put = |id| make_put_event(id, "harvest", key, 1_700_000_000_000);
        let mut delete = put("delete");
        delete.event_type = "io.gamja.storage.object.delete".into();
        let rows = |router: &MicroStoreTableRouter, id| indexed_rows(router, id, "harvest", key);
        if let Some(root) = std::env::var_os(CHILD) {
            let pair = K4ReplicatedAgentPair::start_in(root.as_ref(), "rag-source", 87, 1, false)?;
            let router = pair.primary().table_router().unwrap();
            let spec = default_rag_table_schema(TableId(2000), &policy, "root", None, 0)?.into();
            let id =
                create_on_non_primary_shard(&pair.primary().microstore_router(), &router, &spec)?;
            let rt = router.metadata_authority_engine()?;
            let rag = rt.auto_rag();
            rag.attach_object_reader(reader.clone());
            let rpc = AgentAutoRagRpc::new(router.clone());
            rpc.handle(AutoRagRpcReq::UpsertPolicy(policy.clone()))?;
            rpc.process_outbox_event(put("initial"))?;
            let failures = rag.list_dlq(Some(pid), 10, None)?.entries;
            assert_eq!(failures.len(), 1);
            assert!(failures[0].error.contains("temporary range failure"));
            assert!(failures[0].error.len() < 5000);
            let entry = failures[0].entry_id.clone();
            assert_eq!(rag.replay_dlq(Some(pid), 1)?.still_failing, 1);
            assert_eq!(rag.stats(pid)?.dlq_count, 1);
            assert_eq!(rag.list_dlq(Some(pid), 1, None)?.entries[0].entry_id, entry);
            reader.0.write().fail_read = false;
            reader.0.write().object = Some((2, b"new".to_vec()));
            rpc.process_outbox_event(delete.clone())?;
            assert_eq!(
                rows(&router, id)?[0]["body"],
                AttributeValue::S("new".into())
            );
            reader.0.write().object = None;
            rpc.process_outbox_event(put("delayed"))?;
            assert!(rows(&router, id)?.is_empty());
            reader.0.write().heads = 0;
            reader.0.write().stop_before_ack = true;
            rag.replay_dlq(Some(pid), 1)?;
            panic!("replay missed interruption");
        }
        let root = tempfile::tempdir()?;
        let status = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", "auto_rag_multishard::durability::source_replay_survives_promotion_and_reconciles_replacements"])
            .env(CHILD, root.path())
            .env("TMPDIR", root.path())
            .status()?;
        assert_eq!(status.code(), Some(LOST_CONFIRMATION));
        let mut pair = K4ReplicatedAgentPair::start_in(root.path(), "rag-source", 87, 2, true)?;
        let table;
        {
            let router = pair.primary().table_router().unwrap();
            let id = router
                .get_table_schema_by_name(&TableName::parse(&policy.target_table)?)?
                .id;
            table = id;
            reader.0.write().object = Some((3, b"new".to_vec()));
            reader.0.write().fail_read = false;
            let rt = router.metadata_authority_engine()?;
            let rag = rt.auto_rag();
            rag.attach_object_reader(reader.clone());
            let w = AutoRagWorker::zero_egress(rt.engine().clone())
                .with_table_target(Arc::new(router.engine_for_table(id)?.engine().clone()))
                .with_source(reader.clone());
            let entry = rag.list_dlq(Some(pid), 1, None)?.entries[0]
                .entry_id
                .clone();
            w.recover_publications(8)?;
            assert!(rows(&router, id)?.is_empty());
            assert_eq!(rag.list_dlq(Some(pid), 1, None)?.entries[0].entry_id, entry);
            let rpc = AgentAutoRagRpc::new(router.clone());
            rpc.process_outbox_event(delete.clone())?;
            reader.0.write().dataset = DatasetId(43);
            assert_eq!(rag.replay_dlq(Some(pid), 1)?.still_failing, 1);
            reader.0.write().dataset = DatasetId(42);
            reader.0.write().object = Some((4, vec![0; (1 << 20) + 1]));
            assert_eq!(rag.replay_dlq(Some(pid), 1)?.still_failing, 1);
            assert_eq!(
                rows(&router, id)?[0]["body"],
                AttributeValue::S("new".into())
            );
            reader.0.write().object = Some((5, b"new".to_vec()));
            reader.0.write().heads = 0;
            reader.0.write().replace_after_check = Some((6, b"winner".to_vec()));
            assert_eq!(rag.replay_dlq(Some(pid), 1)?.recovered, 1);
            assert_eq!(
                rows(&router, id)?[0]["body"],
                AttributeValue::S("winner".into())
            );
            assert_eq!(rag.stats(pid)?.dlq_count, 0);
            assert_eq!(rag.stats(pid)?.failed_events, 1);
            assert_eq!(rag.replay_dlq(Some(pid), 1)?.attempted, 0);
            // A delayed delete also rehydrates a put. Recreating the same
            // bytes and ETag with a new inode must force a second observation.
            reader.0.write().fail_read = true;
            let mut delayed = delete.clone();
            delayed.id = "delayed-delete".into();
            rpc.process_outbox_event(delayed)?;
            assert_eq!(rag.stats(pid)?.dlq_count, 1);
            reader.0.write().fail_read = false;
            reader.0.write().heads = 0;
            reader.0.write().replace_after_check = Some((7, b"winner".to_vec()));
            assert_eq!(rag.replay_dlq(None, 1)?.recovered, 1);
            assert_eq!(reader.0.read().heads, 6);
            assert_eq!(rag.stats(pid)?.dlq_count, 0);
            assert_eq!(rag.stats(pid)?.failed_events, 2);
            // Direct agent replay: real IDs, budget exhaustion, selector rejection.
            use AutoRagRpcReq::{Mutate, ReplayDlq as Rd};
            use AutoRagRpcResp::{ReplayReport as Rr, Replayed as Rpd};
            use contracts::auto_rag::rpc::PolicyMutation::Replay as MR;
            let fk = "fruit/fail.txt";
            let exp = rag.get_policy(pid)?.unwrap().binding.unwrap();
            let q = |p: Option<&str>, e: Option<&str>, limit| Rd {
                policy_id: p.map(Into::into),
                entry_id: e.map(Into::into),
                limit,
            };
            let m = |limit| {
                let (policy_id, expected) = (pid.clone(), exp.clone());
                Mutate {
                    policy_id,
                    change: MR {
                        expected,
                        entry_id: None,
                        limit,
                    },
                }
            };
            let dlq = || rag.list_dlq(Some(pid), 10, None).unwrap().entries;
            let run = |r| match rpc.handle(r).unwrap() {
                Rr(x) | Rpd(x, _) => (x.attempted, x.recovered, x.still_failing, x.replayed_ids),
                o => panic!("{o:?}"),
            };
            reader.0.write().fail_read = true;
            rpc.process_outbox_event(put("ok-1"))?;
            rpc.process_outbox_event(make_put_event("bad-1", "harvest", fk, 1_700_000_000_000))?;
            (reader.0.write().fail_read, reader.0.write().fail_key) = (false, Some(fk.into()));
            let es = dlq();
            let i = usize::from(es[0].object_key != key);
            let (ok, fail) = (es[i].entry_id.clone(), es[1 - i].entry_id.clone());
            for r in [q(None, Some(&ok), 1), q(None, None, 0), m(0)] {
                assert!(matches!(rpc.handle(r), Err(Error::InvalidArgument(_))));
            }
            assert_eq!(dlq().len(), 2);
            assert_eq!(run(q(Some(pid), Some(&fail), 1)), (1, 0, 1, vec![]));
            let (a, rc, sf, ids) = run(q(None, None, 1));
            assert!((a, rc + sf, dlq().len()) == (1, 1, 2 - rc));
            let got_ok = if rc == 1 {
                ids
            } else {
                run(q(None, None, 2)).3
            };
            assert_eq!(got_ok, [ok]);
            reader.0.write().fail_read = true;
            rpc.process_outbox_event(put("ok-2"))?;
            reader.0.write().fail_read = false;
            let es = dlq();
            let ok2 = es[usize::from(es[0].entry_id == fail)].entry_id.clone();
            assert_eq!(run(m(2)), (2, 1, 1, vec![ok2]));
            reader.0.write().fail_key = None;
            let saved = reader.0.write().object.take();
            assert_eq!(run(q(Some(pid), Some(&fail), 1)), (1, 1, 0, vec![fail]));
            reader.0.write().object = saved;
            use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
            use std::{sync::mpsc, thread, time::Duration};
            let w2 = AutoRagWorker::zero_egress(rt.engine().clone())
                .with_table_target(Arc::new(router.engine_for_table(id)?.engine().clone()))
                .with_source(reader.clone());
            let (cur, rw) = (w.get_policy(pid)?.unwrap(), || reader.0.write());
            let mut chg = cur.clone();
            chg.prefix_filter = "other/".into();
            let seed = |t| -> Result<Vec<_>> {
                rw().fail_read = true;
                for (s, k) in [("a", key), ("b", fk)] {
                    rpc.process_outbox_event(make_put_event(&format!("{t}{s}"), "harvest", k, 0))?;
                }
                rw().fail_read = false;
                Ok(dlq())
            };
            let one = |e: &str| w.replay_dlq_filtered(Some(pid), Some(e), 1);
            let nf = |e: &str| matches!(one(e), Err(Error::NotFound));
            for c in ["live", "rep", "del", "pol"] {
                let es = seed(c)?;
                let (k1, e2) = (es[0].object_key.clone(), es[1].entry_id.clone());
                let k2 = es[1].object_key.clone();
                let ((wtx, wrx), (dtx, drx)) = (mpsc::channel(), mpsc::channel());
                let drx = parking_lot::Mutex::new(drx);
                let (st, fi) = (AtomicUsize::new(0), AtomicBool::new(false));
                let (wc, pc, ec) = (w2.clone(), pid.clone(), e2.clone());
                if c == "rep" {
                    rw().fail_key = Some(k2);
                }
                rw().on_head = Some(Arc::new(move |hk| {
                    let n = st.fetch_add(1, SeqCst);
                    if hk == k1 && !fi.swap(true, SeqCst) {
                        if matches!(c, "live" | "pol") {
                            let _ = wtx.send(());
                            thread::sleep(Duration::from_millis(20));
                        } else {
                            wc.replay_dlq_filtered(Some(&pc), Some(&ec), 1).unwrap();
                        }
                    } else if c == "live" && hk != k1 && n >= 3 && fi.swap(false, SeqCst) {
                        drx.lock()
                            .recv_timeout(Duration::from_secs(5))
                            .expect("blocked");
                    }
                }));
                let r = thread::scope(|s| {
                    if matches!(c, "live" | "pol") {
                        let (dst, wr, cr) = (if c == "pol" { &chg } else { &cur }, &w, &cur);
                        s.spawn(move || {
                            let _ = wrx.recv();
                            wr.replace_policy(dst, Some(cr)).unwrap();
                            let _ = dtx.send(());
                        });
                    }
                    w.replay_dlq(Some(pid), 2)
                })?;
                (rw().on_head, rw().fail_key) = (None, None);
                let t = (r.attempted, r.recovered, r.still_failing);
                let ok1 = || one(&e2).unwrap().recovered;
                if c == "pol" {
                    w.replace_policy(&cur, Some(&chg))?;
                }
                match c {
                    "live" => assert_eq!(t, (2, 2, 0)),
                    "rep" => assert_eq!((t, dlq()[0].retry_count, ok1()), ((2, 1, 1), 2, 1)),
                    "del" => assert_eq!((t, nf(&e2)), ((1, 1, 0), true)),
                    _ => assert_eq!((t, ok1()), ((2, 1, 1), 1)),
                }
            }
            let (ce, n0) = (
                seed("cmp")?[1].entry_id.clone(),
                w.stats(pid)?.indexed_objects,
            );
            let (a, b) = thread::scope(|s| {
                let h = s.spawn(|| w.replay_dlq(Some(pid), 2));
                Ok::<_, Error>((w.replay_dlq(Some(pid), 2)?, h.join().unwrap()?))
            })?;
            assert_eq!(
                (a.attempted + b.attempted, a.recovered + b.recovered),
                (2, 2)
            );
            assert_eq!((a.still_failing + b.still_failing, nf(&ce)), (0, true));
            assert_eq!(w.stats(pid)?.indexed_objects - n0, 2);
            let saved = rw().object.take();
            let mut df = make_put_event("dfk", "harvest", fk, 0);
            df.event_type = "io.gamja.storage.object.delete".into();
            rpc.process_outbox_event(df)?;
            rw().object = saved;
            // A stale backfill payload must use the same authority as replay.
            let backfill = w.clone().with_dataset(Some(DatasetId(42)));
            let stale = contracts::auto_rag::AutoRagObjectEvent::from_cloud_event(
                &put("backfill"),
                Some(b"historical".to_vec()),
            )?;
            let current = w.get_policy(pid)?.unwrap();
            let chunk = backfill.stage_backfill_chunk_for_generation(
                &current,
                vec![stale],
                id,
                0,
                false,
            )?;
            assert_eq!(
                backfill.commit_backfill_meta_for_generation(&current, vec![chunk], 0)?,
                1
            );
            assert_eq!(
                rows(&router, id)?[0]["body"],
                AttributeValue::S("winner".into())
            );
            reader.0.write().object = Some((8, vec![]));
            rpc.process_outbox_event(put("empty"))?;
            assert!(w.get_index_record(pid, "harvest", key)?.is_some());
            reader.0.write().object = None;
            rpc.process_outbox_event(delete)?;
            assert!(w.get_index_record(pid, "harvest", key)?.is_none());
            assert!(rows(&router, id)?.is_empty());
            let expired = model::time::now_ms() + table::engine::cdc_gate::CDC_STREAM_RETENTION_MS;
            let engine = router
                .engine_for_table(id)?
                .engine()
                .clone()
                .with_clock(Arc::new(move || expired));
            let count = engine.table_metrics(id)?.cdc_events_pending as usize;
            assert!(count > 0);
            assert_eq!(
                table::workers::GsiApplier::new(&engine).reclaim_expired_cdc(id, count)?,
                count
            );
            // Paged DLQ replay: scan order, in-replay disappearance, continuation.
            use contracts::auto_rag::DLQ_PAGE_SIZE as N;
            let (store, seen) = (rt.engine().store(), Arc::new(RwLock::new(Vec::new())));
            (rw().object, rw().fail_read) = (Some((9, b"tmp".to_vec())), true);
            for i in 0..=N {
                let mut ev = make_put_event(&format!("p{i}"), "harvest", &format!("fruit/{i}"), 0);
                ev.event_type = "io.gamja.storage.object.delete".into();
                rpc.process_outbox_event(ev)?;
            }
            let p1 = rag.list_dlq(Some(pid), N, None)?;
            let p2 = rag.list_dlq(Some(pid), N, p1.next_cursor.as_deref())?;
            let mut entries: Vec<_> = p1.entries.into_iter().chain(p2.entries).collect();
            let gone = entries.remove(N - 1).entry_id;
            let exp: Vec<_> = entries.into_iter().map(|e| e.object_key).collect();
            let (sv, pc, gc) = (seen.clone(), pid.clone(), gone.clone());
            let rc = reader.clone();
            rw().on_head = Some(Arc::new(move |hk| {
                sv.write().push(hk.to_owned());
                if sv.read().len() == 1 {
                    let o = rc.0.write().object.take();
                    w2.replay_dlq_filtered(Some(&pc), Some(&gc), 1).unwrap();
                    rc.0.write().object = o;
                }
            }));
            let rep = w.replay_dlq(Some(pid), N + 1)?;
            (rw().on_head, rw().fail_read, rw().object) = (None, false, None);
            assert_eq!(*seen.read(), exp);
            assert_eq!((rep.attempted, rep.recovered, rep.still_failing), (N, 0, N));
            assert_eq!(w.replay_dlq(Some(pid), N)?.recovered, N);
            prove_scan_lease_release_isolated(
                &w.get_policy(pid)?.unwrap(),
                &router.get_table_schema(id)?,
                store,
            )?;
        }
        let drained = |pair: &K4ReplicatedAgentPair| -> Result<()> {
            use contracts::auto_rag::{
                AUTO_RAG_DLQ_PREFIX, AUTO_RAG_DOC_PREFIX, AUTO_RAG_IDX_PREFIX,
                AUTO_RAG_PUBLICATION_PREFIX,
            };
            for shard in pair.primary().microstore_router().shards().iter() {
                shard.runtime().read_fence()?;
            }
            // The source tombstone must survive. Only transient publication
            // keys, DLQ entries, rows and storage pins must disappear.
            let transient = |suffix: &[u8]| [AUTO_RAG_PUBLICATION_PREFIX, suffix].concat();
            for node in [pair.primary(), pair.follower()] {
                super::super::replicated_pair::assert_zero_residual_storage(
                    node,
                    &[
                        AUTO_RAG_DLQ_PREFIX,
                        AUTO_RAG_IDX_PREFIX,
                        AUTO_RAG_DOC_PREFIX,
                        &transient(b"pin/"),
                        &transient(b"reading/"),
                        &transient(b"policy/"),
                        &transient(b"pending/"),
                        &transient(b"cleanup/"),
                        &transient(b"candidate/"),
                        &table::keys::row_prefix(table)?,
                        &table::keys::cdc_prefix(table)?,
                        &table::keys::cdc_pin_prefix(table)?,
                        &table::keys::cdc_release_prefix(table)?,
                    ],
                )?;
            }
            Ok(())
        };
        drained(&pair)?;
        pair.restart(true)?;
        drained(&pair)?;
        pair.shutdown()
    }
}
