use crate::{
    auto_rag::{
        AutoRagWorker, ChunkEmbedder, ContentFormat, approx_token_count, chunk_bytes, chunk_text,
        ensure_rag_table, split_fastcdc_source_chunks, stream_chunk_reader,
    },
    test_support::{hybrid_req, temp_engine},
};
use contracts::{
    auto_rag::{
        AUTO_RAG_DLQ_PREFIX, AutoRagPolicy, CreateAutoRagPolicyReq, DLQ_PAGE_SIZE,
        EmbedEndpointConfig,
    },
    events::{CloudEvent, EventSeverity},
    table::{KeyScalar, TableId, VectorSearchPort},
};
use model::{Error, Result, cdc::FastCdcParams};
use serde_json::json;
use std::{
    io::Cursor,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

struct MockEmbedder(usize, AtomicBool, AtomicUsize);
impl MockEmbedder {
    fn new(dim: usize, fail: bool) -> Self {
        Self(dim, AtomicBool::new(fail), AtomicUsize::new(0))
    }
}
impl ChunkEmbedder for MockEmbedder {
    fn embed_batch(&self, texts: &[&str]) -> Result<Vec<Vec<f32>>> {
        if self.1.load(Ordering::Relaxed) {
            return Err(Error::backend_message("503"));
        }
        self.2.fetch_add(texts.len(), Ordering::Relaxed);
        Ok(texts
            .iter()
            .map(|t| {
                let b = *blake3::hash(t.as_bytes()).as_bytes();
                let mut v: Vec<f32> = (0..self.0)
                    .map(|i| f32::from(b[i % 32]) / 255.0 + 0.01)
                    .collect();
                let inv = 1.0 / v.iter().map(|x| x * x).sum::<f32>().sqrt().max(1e-6);
                v.iter_mut().for_each(|x| *x *= inv);
                v
            })
            .collect())
    }
}

fn mk_pol(
    id: &str,
    bkt: &str,
    pfx: &str,
    tbl: &str,
    tok: usize,
    ov: usize,
    dense: Option<EmbedEndpointConfig>,
) -> AutoRagPolicy {
    let mut policy = CreateAutoRagPolicyReq {
        policy_id: id.into(),
        source_bucket: bkt.into(),
        prefix_filter: pfx.into(),
        target_table: tbl.into(),
        vector_index_name: dense.as_ref().map(|_| "rag_vec".into()),
        sparse_index_name: Some("rag_bm25".into()),
        chunk_tokens: tok,
        chunk_overlap: ov,
        sparse_bm25: true,
        dense_embed: dense,
        max_object_bytes: 8 << 20,
        enabled: true,
    }
    .into_policy(1_700_000_000_000)
    .unwrap();
    policy.source_owner = Some(contracts::auto_rag::SourceOwner {
        account_id: "team-a".into(),
        dataset: 1,
        revision: 1,
        owner_generation: 2,
    });
    policy
}

fn s3_ev(id: &str, kind: &str, ts: u64, bkt: &str, key: &str, etag: Option<&str>) -> CloudEvent {
    let data = match etag {
        Some(e) => json!({"bucket":bkt,"key":key,"etag":e,"content_type":"text/markdown"}),
        None => json!({"bucket":bkt,"key":key}),
    };
    CloudEvent::new(
        id,
        "gamja/s3",
        kind,
        ts,
        format!("{bkt}/{key}"),
        EventSeverity::Info,
        data,
    )
}

// The CLI and gateway tests compare their decoded MDX examples to this shared fixture.
#[test]
fn website_rag_policies_index_and_search_after_failover() -> Result<()> {
    use crate::{
        auto_rag::{AutoRagIndexer, IndexObjectRequest, object_partition_key, validate_rag_target},
        test_support::K4TableCluster,
    };
    use contracts::table::{AttributeValue, HybridQueryReq, json_codec::decode_create_table};

    let guide = include_str!("../../../../apps/website/content/docs/tables-vector-rag.mdx");
    let create = guide
        .split_once("-d '")
        .unwrap()
        .1
        .split_once('\'')
        .unwrap()
        .0;
    let now = 1_700_000_000_000;
    let (spec, _) = decode_create_table(&serde_json::from_str(create).unwrap(), now)?;
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../apps/website/tests/rag-guide.json"
    ))
    .unwrap();
    let policies: [CreateAutoRagPolicyReq; 2] =
        serde_json::from_value(fixture["policies"].clone()).unwrap();
    let hybrid: HybridQueryReq = serde_json::from_value(fixture["query"].clone()).unwrap();
    assert_eq!(hybrid.dense_vector.as_ref().unwrap().len(), 4);
    let schema = spec.into_schema(hybrid.table_id);

    for (dense, request) in [false, true].into_iter().zip(policies) {
        let policy = request.into_policy(now)?;
        assert_eq!(policy.target_table, schema.name);
        assert_eq!(policy.dense_embed.is_some(), dense);
        validate_rag_target(&schema, &policy)?;
        let mut query = hybrid.clone();
        if !dense {
            query.dense_index = None;
            query.dense_vector = None;
        }
        query.validate()?;

        let mut cluster = K4TableCluster::new(&policy.policy_id)?;
        let embedder = MockEmbedder::new(4, false);
        let bucket = &policy.source_bucket;
        for (shard, engine) in cluster.primary_engines.iter().enumerate() {
            engine.create_table(&schema)?;
            let key = (0..256)
                .map(|i| format!("recovery-{i}.txt"))
                .find(|key| cluster.shard_for_pk(&object_partition_key(bucket, key)) == shard)
                .unwrap();
            let indexer =
                AutoRagIndexer::new(engine, &embedder, FastCdcParams::new(2048, 4096, 8192));
            let outcome = indexer.index_object(IndexObjectRequest {
                policy: &policy,
                bucket,
                object_key: &key,
                etag: None,
                content_type: Some("text/plain"),
                payload: b"Disaster recovery and failover procedures",
                exact_source_chunks: None,
                prev_record: None,
                now_ms: now,
            })?;
            assert_eq!(outcome.indexed_chunks, 1);
        }
        let check_hits = |cluster: &K4TableCluster| -> Result<()> {
            for engine in &cluster.primary_engines {
                let response = engine.hybrid_query(&query)?;
                assert_eq!(response.items.len(), 1);
                let hit = &response.items[0];
                assert_eq!(hit.sparse_rank, Some(1));
                assert_eq!(hit.dense_rank, dense.then_some(1));
                assert_eq!(
                    hit.item.as_ref().unwrap()["policy_id"],
                    AttributeValue::S(policy.policy_id.clone())
                );
            }
            Ok(())
        };
        check_hits(&cluster)?;
        std::mem::swap(&mut cluster.primary_paths, &mut cluster.follower_paths);
        cluster.restart();
        check_hits(&cluster)?;
    }
    Ok(())
}

#[test]
fn auto_rag_chunking_fastcdc_incremental_diff_and_bm25_lifecycle() -> Result<()> {
    // 1. CJK/Markdown/JSON/binary/max-bytes chunker safety.
    let cpol = mk_pol("chunk-t", "kb", "docs/", "rag_chunks", 64, 12, None);
    let md = "# 감자 스토리지 아키텍처 🚀\n\n감자(Gamja)는 Rust 기반 분산 스토리지 엔진입니다. 서울역과 부산역 데이터를 안전하게 저장합니다.\n\n## FastCDC & Auto-RAG\n\n```rust\nfn main() { println!(\"hello 감자 🌍\"); }\n```\n\n한국어 토크나이저는 2-gram CJK 인덱싱을 통해 외부 API 비용 없이 검색을 지원합니다. 추가 문단으로 오버랩과 토큰 상한을 테스트합니다. 가나다라마바사아자차카타파하!";
    let cs = chunk_bytes(md.as_bytes(), Some("text/markdown"), "docs/arch.md", &cpol)?;
    assert!(cs.len() >= 2);
    for (i, c) in cs.iter().enumerate() {
        assert_eq!(c.index, i);
        assert!(!c.text.is_empty());
        assert!(md.is_char_boundary(c.byte_start) && md.is_char_boundary(c.byte_end));
        assert_eq!(&md[c.byte_start..c.byte_end], c.text);
        let toks = approx_token_count(&c.text);
        assert!((1..=cpol.chunk_tokens).contains(&toks));
        if i > 0 && c.byte_start < cs[i - 1].byte_end {
            assert!(
                approx_token_count(&md[c.byte_start..cs[i - 1].byte_end]) <= cpol.chunk_overlap
            );
        }
    }
    let jdoc = serde_json::to_string(&vec![
        json!("alpha-prefix"),
        json!({"id":1,"t":"서울 복구","b":"a ".repeat(40)}),
        json!("beta-middle"),
        json!({"id":2,"t":"NVMe","b":"b ".repeat(40)}),
        json!(42),
        json!({"id":3,"t":"SPFresh","b":"c ".repeat(40)}),
    ])
    .unwrap();
    let jchunks = chunk_text(&jdoc, ContentFormat::Json, 48, 8);
    assert!(jchunks.len() >= 2);
    for (i, c) in jchunks.iter().enumerate() {
        assert_eq!(c.index, i);
        assert_eq!(&jdoc[c.byte_start..c.byte_end], c.text);
        let toks = approx_token_count(&c.text);
        assert!((1..=48).contains(&toks));
        if i > 0 && c.byte_start < jchunks[i - 1].byte_end {
            assert!(approx_token_count(&jdoc[c.byte_start..jchunks[i - 1].byte_end]) <= 8);
        }
    }
    for needle in [
        "alpha-prefix",
        "서울 복구",
        "beta-middle",
        "NVMe",
        "42",
        "SPFresh",
    ] {
        assert!(
            jchunks.iter().any(|c| c.text.contains(needle)),
            "missing JSON element {needle} in chunks"
        );
    }
    assert!(chunk_bytes(b"", Some("text/plain"), "docs/e.txt", &cpol)?.is_empty());
    assert!(
        chunk_bytes(
            &[0x89, b'P', b'N', b'G', 0, 0xff],
            Some("image/png"),
            "docs/l.png",
            &cpol
        )?
        .is_empty()
    );
    let mut small = cpol;
    small.max_object_bytes = 32;
    assert!(matches!(
        stream_chunk_reader(
            &mut Cursor::new("x".repeat(128).into_bytes()),
            Some("text/plain"),
            "docs/b.txt",
            &small
        ),
        Err(Error::InvalidArgument(_))
    ));

    // 2. FastCDC incremental diff embeds only modified chunks + API key redaction.
    let (_d, _s, engine) = temp_engine("rag-main.img")?;
    let dpol = mk_pol(
        "hybrid-diff",
        "docs-b",
        "guides/",
        "rag_hybrid",
        512,
        32,
        Some(EmbedEndpointConfig {
            endpoint_url: "http://127.0.0.1:11434/api/embeddings".into(),
            model: "nomic".into(),
            credentials: Some(contracts::auto_rag::SecretRef {
                role_arn: "arn:gamja:iam::team-a:role/embed".into(),
                secret_arn: "arn:gamja:secretsmanager:us-east-1:team-a:secret:embed-main".into(),
            }),
            dimensions: 4,
            allow_local_loopback: true,
        }),
    );
    ensure_rag_table(&engine, TableId(801), &dpol)?;
    let emb = Arc::new(MockEmbedder::new(4, false));
    let cdc = FastCdcParams::new(2048, 4096, 8192);
    let worker = AutoRagWorker::new(engine.clone(), emb.clone()).with_fastcdc_params(cdc);
    worker.upsert_policy(&dpol)?;

    let mut paras: Vec<String> = (0..250).map(|i| format!("## Section {i:03}\nParagraph {i:03} explains Gamja distributed storage, FastCDC deduplication, and NVMe placement token_{i:04}.\n\n")).collect();
    let v1 = paras.concat();
    assert!(split_fastcdc_source_chunks(v1.as_bytes(), cdc).len() >= 4);
    assert!(
        worker.process_cloud_event(
            &s3_ev(
                "e1",
                "object.put",
                1_700_000_001_000,
                "docs-b",
                "guides/m.md",
                Some("et1")
            ),
            Some(v1.as_bytes())
        )?[0]
            .succeeded
    );
    let init = emb.2.load(Ordering::Relaxed);
    assert!(init >= 4);
    let same = worker.process_cloud_event(
        &s3_ev(
            "e2",
            "object.put",
            1_700_000_002_000,
            "docs-b",
            "guides/m.md",
            Some("et1"),
        ),
        Some(v1.as_bytes()),
    )?;
    assert!(
        emb.2.load(Ordering::Relaxed) == init
            && same[0].indexed_chunks == 0
            && same[0].skipped_unchanged_chunks > 0
    );
    paras[120] =
        "## Section 120\nUpdated paragraph 120 adds Korean 감자 자동 색인 support.\n\n".into();
    let v2 = worker.process_cloud_event(
        &s3_ev(
            "e3",
            "object.put",
            1_700_000_003_000,
            "docs-b",
            "guides/m.md",
            Some("et2"),
        ),
        Some(paras.concat().as_bytes()),
    )?;
    let delta = emb.2.load(Ordering::Relaxed) - init;
    assert!(v2[0].succeeded && delta > 0 && delta < init && v2[0].skipped_unchanged_chunks > 0);
    let st = worker.status("hybrid-diff")?;
    let visible = st.policy.credentials().unwrap();
    assert!(visible.role_arn.is_empty());
    assert!(visible.secret_arn.ends_with(":embed-main"));

    // 3. Zero-egress BM25 put, Korean/English search, and atomic delete.
    let bpol = mk_pol("bm25-pol", "kb", "docs/", "rag_bm25_tbl", 64, 12, None);
    let sch = ensure_rag_table(&engine, TableId(802), &bpol)?;
    let zw = AutoRagWorker::zero_egress(engine.clone());
    zw.upsert_policy(&bpol)?;
    let ko_md = "# 서울역 분산 스토리지 가이드\n\n서울역 고속철도 관제 시스템은 rust nvme storage 엔진으로 실시간 로그를 저장합니다.";
    assert!(
        zw.process_cloud_event(
            &s3_ev(
                "ep",
                "object.put",
                1_700_000_010_000,
                "kb",
                "docs/seoul.md",
                Some("k1")
            ),
            Some(ko_md.as_bytes())
        )?[0]
            .indexed_chunks
            >= 1
    );
    let bm25_q = |q: &str| {
        let mut r = hybrid_req(sch.id, 5);
        (r.sparse_index, r.text_query, r.consistent_read, r.explain) =
            (Some("rag_bm25".into()), Some(q.into()), true, false);
        engine.hybrid_query(&r)
    };
    assert_eq!(
        bm25_q("서울역 고속철도")?.items[0].key.pk,
        KeyScalar::String("rag#kb#docs/seoul.md".into())
    );
    assert!(!bm25_q("rust nvme storage")?.items.is_empty());
    assert!(
        zw.process_cloud_event(
            &s3_ev(
                "ed",
                "object.delete",
                1_700_000_020_000,
                "kb",
                "docs/seoul.md",
                None
            ),
            None
        )?[0]
            .deleted_chunks
            >= 1
    );
    assert!(
        zw.get_index_record("bm25-pol", "kb", "docs/seoul.md")?
            .is_none()
            && bm25_q("서울역 rust")?.items.is_empty()
    );
    let bst = zw.stats("bm25-pol")?;
    assert_eq!((bst.indexed_objects, bst.deleted_objects), (1, 1));
    Ok(())
}

#[test]
fn dlq_captures_embedder_failure_and_replay_recovers() -> Result<()> {
    let (_dir, store, engine) = temp_engine("rag-dlq.img")?;
    let pol = mk_pol(
        "dlq-p",
        "corpus",
        "notes/",
        "rag_dlq",
        64,
        8,
        Some(EmbedEndpointConfig {
            endpoint_url: "https://embed.example.com/v1/embeddings".into(),
            model: "bge-m3".into(),
            credentials: Some(contracts::auto_rag::SecretRef {
                role_arn: "arn:gamja:iam::team-a:role/embed".into(),
                secret_arn: "arn:gamja:secretsmanager:us-east-1:team-a:secret:sk-dlq".into(),
            }),
            dimensions: 4,
            allow_local_loopback: false,
        }),
    );
    let sch = ensure_rag_table(&engine, TableId(803), &pol)?;
    let failing = AutoRagWorker::new(engine.clone(), Arc::new(MockEmbedder::new(4, true)));
    failing.upsert_policy(&pol)?;
    let res = failing.process_cloud_event(
        &s3_ev(
            "ef",
            "object.put",
            1_700_000_030_000,
            "corpus",
            "notes/inc.md",
            Some("et"),
        ),
        Some(b"# Incident\n\nStorage node recovery and quorum replay verified."),
    )?;
    assert!(
        !res[0].succeeded
            && res[0].dlq_entry_id.is_some()
            && failing
                .list_dlq(Some("dlq-p"), DLQ_PAGE_SIZE, None)?
                .entries[0]
                .object_key
                == "notes/inc.md"
    );
    let mut dlq_raw = 0usize;
    crate::engine::store_io::scan_snapshot_prefix(
        &store.snapshot()?,
        AUTO_RAG_DLQ_PREFIX,
        None,
        true,
        |_, _| {
            dlq_raw += 1;
            Ok(true)
        },
    )?;
    let fs = failing.stats("dlq-p")?;
    assert_eq!(
        (
            dlq_raw,
            fs.failed_events,
            fs.dlq_count,
            fs.last_error.is_some()
        ),
        (1, 1, 1, true)
    );

    let healthy = AutoRagWorker::new(engine.clone(), Arc::new(MockEmbedder::new(4, false)));
    let rep = healthy.replay_dlq(Some("dlq-p"), 32)?;
    assert_eq!((rep.attempted, rep.recovered, rep.still_failing), (1, 1, 0));
    let rs = healthy.stats("dlq-p")?;
    assert!(
        healthy
            .list_dlq(Some("dlq-p"), DLQ_PAGE_SIZE, None)?
            .entries
            .is_empty()
            && rs.dlq_count == 0
            && rs.last_error.is_none()
            && rs.indexed_chunks >= 1
    );
    let mut q = hybrid_req(sch.id, 5);
    (
        q.dense_index,
        q.dense_vector,
        q.sparse_index,
        q.text_query,
        q.nprobe,
        q.consistent_read,
        q.explain,
    ) = (
        Some("rag_vec".into()),
        Some(vec![0.5; 4]),
        Some("rag_bm25".into()),
        Some("quorum replay".into()),
        Some(4),
        true,
        false,
    );
    assert!(!engine.hybrid_query(&q)?.items.is_empty());
    Ok(())
}

#[test]
fn auto_rag_store_rejects_legacy_json_records_fail_closed() -> Result<()> {
    let (_dir, store, engine) = temp_engine("rag-legacy-reject.img")?;
    let pol = mk_pol("legacy-pol", "kb", "docs/", "rag_legacy", 64, 8, None);
    let legacy_pol_json = serde_json::to_vec(&pol).unwrap();
    let legacy_stats_json = serde_json::to_vec(&contracts::auto_rag::AutoRagStats {
        policy_id: "legacy-pol".into(),
        ..Default::default()
    })
    .unwrap();
    store.transaction(|tx| {
        tx.put(
            &[contracts::auto_rag::AUTO_RAG_POLICY_PREFIX, b"legacy-pol"].concat(),
            &legacy_pol_json,
        )?;
        tx.put(
            &[contracts::auto_rag::AUTO_RAG_STATS_PREFIX, b"legacy-pol"].concat(),
            &legacy_stats_json,
        )?;
        Ok(())
    })?;
    let worker = AutoRagWorker::zero_egress(engine);
    assert!(matches!(
        worker.get_policy("legacy-pol"),
        Err(Error::Corruption(_))
    ));
    assert!(matches!(worker.list_policies(), Err(Error::Corruption(_))));
    assert!(matches!(
        worker.stats("legacy-pol"),
        Err(Error::Corruption(_))
    ));
    Ok(())
}

#[test]
fn auto_rag_delete_policy_commits_via_kv_ops_and_survives_reopen() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("rag-del-pol.img");
    let pid = "del-pol-wal";
    {
        let store = crate::test_support::open_store(&img);
        let engine = crate::engine::TableEngine::new_for_test(Arc::clone(&store));
        let worker = AutoRagWorker::zero_egress(engine);
        worker.upsert_policy(&mk_pol(pid, "kb", "docs/", "rag_del", 64, 8, None))?;
        assert!(worker.get_policy(pid)?.is_some());

        worker.delete_policy(pid)?;
        assert!(store.overlay_pending_ops() > 0);
        assert!(worker.get_policy(pid)?.is_none());
    }
    let reopened = crate::engine::TableEngine::new_for_test(crate::test_support::open_store(&img));
    let worker = AutoRagWorker::zero_egress(reopened);
    assert!(worker.get_policy(pid)?.is_none());
    Ok(())
}

#[test]
fn auto_rag_worker_mutations_commit_via_wal_zero_cow_gen_bump_and_recover() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("rag-wal-recover.img");
    let pid = "wal-rag-pol";
    let pol = mk_pol(
        pid,
        "corpus",
        "docs/",
        "rag_wal_tbl",
        64,
        8,
        Some(EmbedEndpointConfig {
            endpoint_url: "https://embed.example.com/v1/embeddings".into(),
            model: "bge-m3".into(),
            credentials: Some(contracts::auto_rag::SecretRef {
                role_arn: "arn:gamja:iam::team-a:role/embed".into(),
                secret_arn: "arn:gamja:secretsmanager:us-east-1:team-a:secret:sk-wal".into(),
            }),
            dimensions: 4,
            allow_local_loopback: false,
        }),
    );
    let gen_before_worker_ops;
    let gen_after_replay;
    {
        let store = crate::test_support::open_store(&img);
        let engine = crate::engine::TableEngine::new_for_test(Arc::clone(&store));
        ensure_rag_table(&engine, TableId(810), &pol)?;
        store.flush_delta_overlay()?;
        gen_before_worker_ops = store.generation()?;

        let failing = AutoRagWorker::new(engine, Arc::new(MockEmbedder::new(4, true)));
        failing.upsert_policy(&pol)?;
        assert_eq!(store.generation()?, gen_before_worker_ops);
        assert!(store.overlay_pending_ops() > 0);

        let failed = failing.process_cloud_event(
            &s3_ev(
                "ew1",
                "object.put",
                1_700_000_040_000,
                "corpus",
                "docs/wal.md",
                Some("et-w1"),
            ),
            Some(b"# WAL Recovery\n\nAuto-RAG DLQ entry must survive WAL recovery."),
        )?;
        assert!(!failed[0].succeeded);
        assert_eq!(store.generation()?, gen_before_worker_ops);

        let rep_fail = failing.replay_dlq(Some(pid), 16)?;
        assert_eq!(
            (
                rep_fail.attempted,
                rep_fail.recovered,
                rep_fail.still_failing
            ),
            (1, 0, 1)
        );
        assert_eq!(store.generation()?, gen_before_worker_ops);
    }

    // Reopen without manual flush: policy, DLQ entry (retry_count == 1), and stats survive WAL replay.
    {
        let store = crate::test_support::open_store(&img);
        assert_eq!(store.generation()?, gen_before_worker_ops);
        let engine = crate::engine::TableEngine::new_for_test(Arc::clone(&store));
        let healthy = AutoRagWorker::new(engine, Arc::new(MockEmbedder::new(4, false)));
        let dlq = healthy.list_dlq(Some(pid), DLQ_PAGE_SIZE, None)?.entries;
        assert_eq!(dlq.len(), 1);
        assert_eq!(dlq[0].retry_count, 1);
        let st_before = healthy.stats(pid)?;
        assert_eq!((st_before.failed_events, st_before.dlq_count), (1, 1));

        let rep_ok = healthy.replay_dlq(Some(pid), 16)?;
        assert_eq!(
            (rep_ok.attempted, rep_ok.recovered, rep_ok.still_failing),
            (1, 1, 0)
        );
        // `commit_success_and_clear_dlq` writes via WAL (pending ops > 0); reopen preserves it.
        assert!(store.overlay_pending_ops() > 0);
        gen_after_replay = store.generation()?;
    }

    // Reopen again after healthy replay: cleared DLQ and recovered stats survive WAL replay.
    let store = crate::test_support::open_store(&img);
    assert_eq!(store.generation()?, gen_after_replay);
    let worker = AutoRagWorker::zero_egress(crate::engine::TableEngine::new_for_test(store));
    assert!(
        worker
            .list_dlq(Some(pid), DLQ_PAGE_SIZE, None)?
            .entries
            .is_empty()
    );
    let st_after = worker.stats(pid)?;
    assert_eq!(
        (
            st_after.dlq_count,
            st_after.indexed_objects,
            st_after.last_error.is_none()
        ),
        (0, 1, true)
    );
    Ok(())
}

#[test]
fn auto_rag_metadata_mutations_invoke_bridge_and_fail_closed_when_fenced() -> Result<()> {
    use crate::engine::{KvDurabilityPort, TableEngine};
    use crate::test_support::{K4TableCluster, ReplicatedTableKvBridge};
    use contracts::auto_rag::{AUTO_RAG_DLQ_PREFIX, AUTO_RAG_POLICY_PREFIX, AUTO_RAG_STATS_PREFIX};
    use parking_lot::Mutex;

    struct FencingRagBridge {
        replica: Arc<ReplicatedTableKvBridge>,
        fenced: AtomicBool,
        fail_commit: AtomicBool,
        before_writes: AtomicUsize,
        after_commits: AtomicUsize,
        commits: Mutex<Vec<(TableId, Vec<u8>)>>,
    }

    impl FencingRagBridge {
        fn new(replica: Arc<ReplicatedTableKvBridge>) -> Self {
            Self {
                replica,
                fenced: AtomicBool::new(false),
                fail_commit: AtomicBool::new(false),
                before_writes: AtomicUsize::new(0),
                after_commits: AtomicUsize::new(0),
                commits: Mutex::new(Vec::new()),
            }
        }

        fn reset(&self) {
            self.before_writes.store(0, Ordering::Relaxed);
            self.after_commits.store(0, Ordering::Relaxed);
            self.commits.lock().clear();
        }
    }

    impl KvDurabilityPort for FencingRagBridge {
        fn before_write(&self, _scope_id: u64) -> Result<()> {
            self.before_writes.fetch_add(1, Ordering::Relaxed);
            if self.fenced.load(Ordering::Acquire) {
                return Err(Error::OutcomeUnknown("rag bridge fenced".into()));
            }
            Ok(())
        }

        fn commit_conditional_kv_ops(
            &self,
            scope_id: u64,
            encoded: &[u8],
        ) -> Result<contracts::storage::KvCommitStatus> {
            self.commit_kv_ops(scope_id, encoded)?;
            Ok(contracts::storage::KvCommitStatus::Committed)
        }

        fn commit_kv_ops(&self, scope_id: u64, buf: &[u8]) -> Result<bool> {
            if self.fenced.load(Ordering::Acquire) || self.fail_commit.load(Ordering::Acquire) {
                return Err(Error::OutcomeUnknown("rag quorum lost".into()));
            }
            self.replica.commit_kv_ops(scope_id, buf)?;
            self.commits.lock().push((TableId(scope_id), buf.to_vec()));
            Ok(true)
        }

        fn after_commit(&self, _scope_id: u64, _gen: u64) -> Result<()> {
            self.after_commits.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    }

    let cluster = K4TableCluster::new("rag-bridge")?;
    let store = cluster.primary_stores[2].clone();
    let replica =
        ReplicatedTableKvBridge::primary(store.clone(), cluster.follower_stores[2].clone());
    let bridge = Arc::new(FencingRagBridge::new(replica));
    let engine = TableEngine::with_bridge(
        store,
        bridge.clone(),
        cluster.slab.clone(),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );
    let pol = mk_pol(
        "rag-bridge-1",
        "corpus",
        "docs/",
        "rag_bridge_tbl",
        32,
        4,
        Some(EmbedEndpointConfig {
            endpoint_url: "https://embed.example.com/v1/embeddings".into(),
            model: "bge-m3".into(),
            credentials: Some(contracts::auto_rag::SecretRef {
                role_arn: "arn:gamja:iam::team-a:role/embed".into(),
                secret_arn: "arn:gamja:secretsmanager:us-east-1:team-a:secret:sk-bridge".into(),
            }),
            dimensions: 4,
            allow_local_loopback: false,
        }),
    );
    ensure_rag_table(&engine, TableId(820), &pol)?;

    // 1. Policy upsert invokes DurabilityBridge with \x82rag_policy/ + \x82rag_stats/.
    let healthy = AutoRagWorker::new(engine.clone(), Arc::new(MockEmbedder::new(4, false)));
    bridge.reset();
    healthy.upsert_policy(&pol)?;
    assert_eq!(
        (
            bridge.before_writes.load(Ordering::Relaxed),
            bridge.commits.lock().len(),
            bridge.after_commits.load(Ordering::Relaxed),
        ),
        (1, 1, 1)
    );
    assert!(
        bridge.commits.lock()[0]
            .1
            .windows(AUTO_RAG_POLICY_PREFIX.len())
            .any(|w| w == AUTO_RAG_POLICY_PREFIX)
            && bridge.commits.lock()[0]
                .1
                .windows(AUTO_RAG_STATS_PREFIX.len())
                .any(|w| w == AUTO_RAG_STATS_PREFIX)
    );

    // 2. Large (>48 KiB) DLQ failure exercises extent-backed metadata commit through DurabilityBridge.
    let failing = AutoRagWorker::new(engine.clone(), Arc::new(MockEmbedder::new(4, true)));
    let large_payload = vec![b'a'; 56 * 1024];
    bridge.reset();
    let dlq_res = failing.process_cloud_event(
        &s3_ev(
            "e-big",
            "object.put",
            1_700_000_050_000,
            "corpus",
            "docs/large.txt",
            Some("et-big"),
        ),
        Some(&large_payload),
    )?;
    assert!(!dlq_res[0].succeeded);
    assert_eq!(bridge.commits.lock().len(), 1);
    assert!(
        bridge.commits.lock()[0]
            .1
            .windows(AUTO_RAG_DLQ_PREFIX.len())
            .any(|w| w == AUTO_RAG_DLQ_PREFIX)
    );
    assert_eq!(
        healthy
            .list_dlq(Some(&pol.policy_id), DLQ_PAGE_SIZE, None)?
            .entries
            .len(),
        1
    );

    // 512 chunks plus secondary projections cannot fit the 512-op store.
    // The failed atomic replay must leave the event retryable and no manifest.
    let oversized = healthy.replay_dlq(Some(&pol.policy_id), 8)?;
    assert_eq!((oversized.attempted, oversized.still_failing), (1, 1));
    assert!(
        healthy
            .get_index_record_for_generation(&pol.policy_id, 0, "corpus", "docs/large.txt")?
            .is_none()
    );
    let pending = healthy.list_dlq(Some(&pol.policy_id), DLQ_PAGE_SIZE, None)?;
    assert_eq!(pending.entries.len(), 1);
    assert_eq!(pending.entries[0].retry_count, 1);
    let mut retry_policy = pol.clone();
    retry_policy.chunk_tokens = 512;
    retry_policy.updated_at_ms += 1;
    healthy.upsert_policy(&retry_policy)?;

    // 3. DLQ replay commits recovery + DLQ clear through DurabilityBridge.
    bridge.reset();
    let replay = healthy.replay_dlq(Some(&pol.policy_id), 8)?;
    assert_eq!((replay.attempted, replay.recovered), (1, 1));
    assert!(bridge.commits.lock().len() >= 2);
    assert!(
        healthy
            .list_dlq(Some(&pol.policy_id), DLQ_PAGE_SIZE, None)?
            .entries
            .is_empty()
    );

    // 4. Fenced bridge rejects upsert_policy, delete_policy, and event DLQ/idx commits fail-closed.
    bridge.fenced.store(true, Ordering::Release);
    let pol2 = mk_pol(
        "rag-bridge-blocked",
        "corpus",
        "other/",
        "rag_bridge_tbl",
        32,
        4,
        None,
    );
    assert!(matches!(
        healthy.upsert_policy(&pol2),
        Err(Error::OutcomeUnknown(_))
    ));
    assert!(healthy.get_policy(&pol2.policy_id)?.is_none());

    assert!(matches!(
        healthy.delete_policy(&pol.policy_id),
        Err(Error::OutcomeUnknown(_))
    ));
    assert!(healthy.get_policy(&pol.policy_id)?.is_some());

    assert!(matches!(
        failing.process_cloud_event(
            &s3_ev(
                "e-fence",
                "object.put",
                1_700_000_060_000,
                "corpus",
                "docs/fenced.txt",
                Some("et-f"),
            ),
            Some(b"blocked dlq write"),
        ),
        Err(Error::OutcomeUnknown(_))
    ));
    assert!(
        healthy
            .list_dlq(Some(&pol.policy_id), DLQ_PAGE_SIZE, None)?
            .entries
            .is_empty()
    );

    // 5. Failing commit_kv_ops after staging fails closed without mutating Store.
    bridge.fenced.store(false, Ordering::Release);
    bridge.fail_commit.store(true, Ordering::Release);
    assert!(matches!(
        healthy.upsert_policy(&pol2),
        Err(Error::OutcomeUnknown(_))
    ));
    assert!(healthy.get_policy(&pol2.policy_id)?.is_none());
    Ok(())
}

#[test]
fn process_event_for_policy_scopes_strictly_to_target_policy() -> Result<()> {
    let (_d, _s, engine) = temp_engine("rag-policy-scoped.img")?;
    let pol_a = mk_pol(
        "pol-a",
        "kb",
        "docs/",
        "rag_scoped_a",
        64,
        8,
        Some(EmbedEndpointConfig {
            endpoint_url: "http://127.0.0.1:18081/v1/embeddings".into(),
            model: "model-a".into(),
            credentials: None,
            dimensions: 4,
            allow_local_loopback: true,
        }),
    );
    let pol_b = mk_pol(
        "pol-b",
        "kb",
        "docs/",
        "rag_scoped_b",
        64,
        8,
        Some(EmbedEndpointConfig {
            endpoint_url: "http://127.0.0.1:18082/v1/embeddings".into(),
            model: "model-b".into(),
            credentials: None,
            dimensions: 3,
            allow_local_loopback: true,
        }),
    );
    let pol_zero = mk_pol("pol-zero", "kb", "docs/", "rag_scoped_zero", 64, 8, None);
    let pol_other = mk_pol("pol-other", "kb", "other/", "rag_scoped_other", 64, 8, None);

    ensure_rag_table(&engine, TableId(861), &pol_a)?;
    ensure_rag_table(&engine, TableId(862), &pol_b)?;
    ensure_rag_table(&engine, TableId(863), &pol_zero)?;
    ensure_rag_table(&engine, TableId(864), &pol_other)?;

    let emb_a = Arc::new(MockEmbedder::new(4, false));
    let emb_b = Arc::new(MockEmbedder::new(3, false));
    let worker_a = AutoRagWorker::new(engine.clone(), emb_a.clone());
    let worker_b = AutoRagWorker::new(engine.clone(), emb_b.clone());
    let worker_zero = AutoRagWorker::zero_egress(engine.clone());

    worker_zero.upsert_policy(&pol_a)?;
    worker_zero.upsert_policy(&pol_b)?;
    worker_zero.upsert_policy(&pol_zero)?;
    worker_zero.upsert_policy(&pol_other)?;

    let evt = contracts::auto_rag::AutoRagObjectEvent::from_cloud_event(
        &s3_ev(
            "evt-scoped-1",
            "object.put",
            1_700_000_070_000,
            "kb",
            "docs/spec.md",
            Some("et-scoped"),
        ),
        Some(b"# Spec\nPolicy-scoped Auto-RAG indexing test document.".to_vec()),
    )?;

    // Non-matching policy returns Ok(None) and invokes zero embeddings.
    assert!(
        worker_a
            .process_event_for_policy(&pol_other, &evt)?
            .is_none()
    );
    assert_eq!(emb_a.2.load(Ordering::Relaxed), 0);

    // Processing pol_a with worker_a touches ONLY pol_a (never pol_b or pol_zero).
    let out_a = worker_a
        .process_event_for_policy(&pol_a, &evt)?
        .expect("matching pol_a outcome");
    assert!(out_a.succeeded && out_a.indexed_chunks >= 1);
    assert_eq!(out_a.policy_id, "pol-a");
    assert!(emb_a.2.load(Ordering::Relaxed) >= 1);
    assert_eq!(emb_b.2.load(Ordering::Relaxed), 0);
    assert_eq!(worker_zero.stats("pol-a")?.indexed_objects, 1);
    assert_eq!(worker_zero.stats("pol-b")?.indexed_objects, 0);
    assert_eq!(worker_zero.stats("pol-zero")?.indexed_objects, 0);

    // Processing pol_b with worker_b touches ONLY pol_b with 3-dim embeddings.
    let out_b = worker_b
        .process_event_for_policy(&pol_b, &evt)?
        .expect("matching pol_b outcome");
    assert!(out_b.succeeded && out_b.indexed_chunks >= 1);
    assert_eq!(out_b.policy_id, "pol-b");
    assert!(emb_b.2.load(Ordering::Relaxed) >= 1);
    assert_eq!(worker_zero.stats("pol-b")?.indexed_objects, 1);
    assert_eq!(worker_zero.stats("pol-zero")?.indexed_objects, 0);

    // Processing pol_zero with zero-egress worker succeeds without calling any dense embedder.
    let emb_a_before = emb_a.2.load(Ordering::Relaxed);
    let emb_b_before = emb_b.2.load(Ordering::Relaxed);
    let out_zero = worker_zero
        .process_event_for_policy(&pol_zero, &evt)?
        .expect("matching pol_zero outcome");
    assert!(out_zero.succeeded && out_zero.indexed_chunks >= 1);
    assert_eq!(emb_a.2.load(Ordering::Relaxed), emb_a_before);
    assert_eq!(emb_b.2.load(Ordering::Relaxed), emb_b_before);
    assert_eq!(worker_zero.stats("pol-zero")?.indexed_objects, 1);
    Ok(())
}

struct FixedErrorEmbedder {
    superseded: bool,
}

impl ChunkEmbedder for FixedErrorEmbedder {
    fn embed_batch(&self, _texts: &[&str]) -> Result<Vec<Vec<f32>>> {
        if self.superseded {
            Err(crate::auto_rag::PolicyRevisionSuperseded.into_error())
        } else {
            Err(Error::conflict("ordinary storage conflict"))
        }
    }
}

#[test]
fn ordinary_conflict_error_still_records_dlq_and_retry_count() -> Result<()> {
    let (_d, _s, engine) = temp_engine("rag-ordinary-conflict.img")?;
    let pol = mk_pol(
        "pol-conflict",
        "kb",
        "docs/",
        "rag_conflict_tbl",
        64,
        8,
        Some(EmbedEndpointConfig {
            endpoint_url: "http://127.0.0.1:18089/v1/embeddings".into(),
            model: "model-conflict".into(),
            credentials: None,
            dimensions: 4,
            allow_local_loopback: true,
        }),
    );
    ensure_rag_table(&engine, TableId(869), &pol)?;

    let conflict_worker = AutoRagWorker::new(
        engine.clone(),
        Arc::new(FixedErrorEmbedder { superseded: false }),
    );
    conflict_worker.upsert_policy(&pol)?;

    let evt = contracts::auto_rag::AutoRagObjectEvent::from_cloud_event(
        &s3_ev(
            "evt-conflict-1",
            "object.put",
            1_700_000_080_000,
            "kb",
            "docs/conflict.md",
            Some("et-conflict"),
        ),
        Some(b"# Conflict\nOrdinary Error::Conflict must land in DLQ.".to_vec()),
    )?;

    // 1. Ordinary Error::Conflict records DLQ entry and increments failed_events / dlq_count.
    let outcome = conflict_worker
        .process_event_for_policy(&pol, &evt)?
        .expect("matching policy outcome");
    assert!(!outcome.succeeded);
    assert!(outcome.dlq_entry_id.is_some());
    assert!(
        outcome
            .error
            .as_deref()
            .is_some_and(|msg| msg.contains("ordinary storage conflict"))
    );
    let stats = conflict_worker.stats("pol-conflict")?;
    assert_eq!(stats.failed_events, 1);
    assert_eq!(stats.dlq_count, 1);
    let dlq = conflict_worker
        .list_dlq(Some("pol-conflict"), DLQ_PAGE_SIZE, None)?
        .entries;
    assert_eq!(dlq.len(), 1);
    assert_eq!(dlq[0].retry_count, 0);

    // 2. Replaying DLQ under ordinary Error::Conflict updates retry_count and keeps entry in DLQ.
    let rep = conflict_worker.replay_dlq(Some("pol-conflict"), 10)?;
    assert_eq!(rep.attempted, 1);
    assert_eq!(rep.recovered, 0);
    assert_eq!(rep.still_failing, 1);
    let dlq_after = conflict_worker
        .list_dlq(Some("pol-conflict"), DLQ_PAGE_SIZE, None)?
        .entries;
    assert_eq!(dlq_after.len(), 1);
    assert_eq!(dlq_after[0].retry_count, 1);

    // 3. PolicyRevisionSuperseded propagates without adding DLQ entries or mutating retry_count.
    let superseded_worker =
        AutoRagWorker::new(engine, Arc::new(FixedErrorEmbedder { superseded: true }));
    let sup_res = superseded_worker.process_event_for_policy(&pol, &evt);
    assert!(matches!(
        sup_res,
        Err(ref err) if crate::auto_rag::PolicyRevisionSuperseded::is_err(err)
    ));
    let sup_rep = superseded_worker.replay_dlq(Some("pol-conflict"), 10);
    assert!(matches!(
        sup_rep,
        Err(ref err) if crate::auto_rag::PolicyRevisionSuperseded::is_err(err)
    ));
    let dlq_final = superseded_worker
        .list_dlq(Some("pol-conflict"), DLQ_PAGE_SIZE, None)?
        .entries;
    assert_eq!(dlq_final.len(), 1);
    assert_eq!(dlq_final[0].retry_count, 1);
    Ok(())
}

#[test]
fn auto_rag_dlq_failure_reopen_and_successful_replay_indexes_vectors_and_rejects_oversized_events()
-> Result<()> {
    use contracts::auto_rag::{
        AutoRagEventKind, AutoRagObjectEvent, MAX_AUTO_RAG_OBJECT_BYTES, MAX_AUTO_RAG_SOURCE_CHUNKS,
    };

    let dir = tempfile::tempdir()?;
    let img = dir.path().join("rag-dlq-reopen-replay.img");
    let pid = "pol-dlq-replay-e2e";
    let pol = mk_pol(
        pid,
        "kb",
        "guides/",
        "rag_dlq_replay_tbl",
        64,
        8,
        Some(EmbedEndpointConfig {
            endpoint_url: "https://embed.example.com/v1/embeddings".into(),
            model: "bge-m3".into(),
            credentials: None,
            dimensions: 4,
            allow_local_loopback: false,
        }),
    );
    let table_id = TableId(871);
    let assert_replayed_vectors =
        |engine: &crate::engine::TableEngine, indexed_chunks: u64| -> Result<()> {
            // Hash-based mock embeddings can rank many chunks from one document first.
            let top_k = usize::try_from(indexed_chunks).expect("fixture chunk count fits in usize");
            let mut vec_q = hybrid_req(table_id, top_k);
            vec_q.dense_index = Some("rag_vec".into());
            vec_q.dense_vector = Some(vec![0.5, 0.5, 0.5, 0.5]);
            vec_q.consistent_read = true;
            let hits = engine.hybrid_query(&vec_q)?;
            assert_eq!(hits.items.len(), top_k);
            for object_key in ["guides/payload-replay.md", "guides/chunks-replay.md"] {
                let pk = KeyScalar::String(format!("rag#kb#{object_key}"));
                assert!(
                    hits.items.iter().any(|hit| hit.key.pk == pk),
                    "missing dense index hit for {object_key}"
                );
            }
            Ok(())
        };

    // 1. Failing embedder: reject oversized unreplayable events fail-closed at admission,
    //    and durably persist accepted Put events (payload + source_chunks) with oversized metadata.
    {
        let store = crate::test_support::open_store(&img);
        let engine = crate::engine::TableEngine::new_for_test(Arc::clone(&store));
        ensure_rag_table(&engine, table_id, &pol)?;
        let failing = AutoRagWorker::new(engine.clone(), Arc::new(MockEmbedder::new(4, true)));
        failing.upsert_policy(&pol)?;

        // Oversized payload and oversized source_chunks must fail closed before DLQ admission.
        let oversized_payload_evt = AutoRagObjectEvent {
            event_id: "evt-oversized-payload".into(),
            kind: AutoRagEventKind::Put,
            bucket: "kb".into(),
            object_key: "guides/too-big.md".into(),
            etag: None,
            content_type: Some("text/markdown".into()),
            timestamp_ms: 1_700_000_090_000,
            payload: Some(vec![0u8; MAX_AUTO_RAG_OBJECT_BYTES as usize + 1]),
            source_chunks: None,
        };
        assert!(matches!(
            failing.process_event_for_policy(&pol, &oversized_payload_evt),
            Err(Error::InvalidArgument(_))
        ));

        let oversized_chunks_evt = AutoRagObjectEvent {
            event_id: "evt-oversized-chunks".into(),
            kind: AutoRagEventKind::Put,
            bucket: "kb".into(),
            object_key: "guides/too-many-chunks.md".into(),
            etag: None,
            content_type: Some("text/markdown".into()),
            timestamp_ms: 1_700_000_090_001,
            payload: None,
            source_chunks: Some(vec![Vec::new(); MAX_AUTO_RAG_SOURCE_CHUNKS + 1]),
        };
        assert!(matches!(
            failing.process_event_for_policy(&pol, &oversized_chunks_evt),
            Err(Error::InvalidArgument(_))
        ));
        assert!(
            failing
                .list_dlq(Some(pid), DLQ_PAGE_SIZE, None)?
                .entries
                .is_empty()
        );

        // Accepted Put event 1: slab-spilled (>4 KiB) payload + oversized non-essential metadata.
        let oversized_ct = format!("text/markdown; note={}", "x".repeat(900));
        let oversized_etag = "e".repeat(1200);
        let slab_payload = format!(
            "# Durable DLQ Replay Guide\n\n{}\n",
            "Gamja storage-native Auto-RAG preserves replayable payloads across restarts. "
                .repeat(80)
        )
        .into_bytes();
        assert!(slab_payload.len() > 4096);
        let payload_evt = AutoRagObjectEvent {
            event_id: "evt-dlq-payload".into(),
            kind: AutoRagEventKind::Put,
            bucket: "kb".into(),
            object_key: "guides/payload-replay.md".into(),
            etag: Some(oversized_etag),
            content_type: Some(oversized_ct.clone()),
            timestamp_ms: 1_700_000_090_100,
            payload: Some(slab_payload),
            source_chunks: None,
        };
        let out1 = failing
            .process_event_for_policy(&pol, &payload_evt)?
            .expect("payload event matched policy");
        assert!(!out1.succeeded && out1.dlq_entry_id.is_some());

        // Accepted Put event 2: pre-chunked source_chunks + oversized content_type.
        let chunks_evt = AutoRagObjectEvent {
            event_id: "evt-dlq-chunks".into(),
            kind: AutoRagEventKind::Put,
            bucket: "kb".into(),
            object_key: "guides/chunks-replay.md".into(),
            etag: Some("etag-chunks-1".into()),
            content_type: Some(oversized_ct),
            timestamp_ms: 1_700_000_090_200,
            payload: None,
            source_chunks: Some(vec![
                b"# Prechunked Alpha\nVector replay check alpha.".to_vec(),
                b"## Prechunked Beta\nVector replay check beta.".to_vec(),
            ]),
        };
        let out2 = failing
            .process_event_for_policy(&pol, &chunks_evt)?
            .expect("chunks event matched policy");
        assert!(!out2.succeeded && out2.dlq_entry_id.is_some());

        assert_eq!(
            failing
                .list_dlq(Some(pid), DLQ_PAGE_SIZE, None)?
                .entries
                .len(),
            2
        );
        assert_eq!(failing.stats(pid)?.dlq_count, 2);

        let mut before_q = hybrid_req(table_id, 10);
        before_q.sparse_index = Some("rag_bm25".into());
        before_q.text_query = Some("replay".into());
        before_q.consistent_read = true;
        assert!(engine.hybrid_query(&before_q)?.items.is_empty());
    }

    // 2. Reopen from disk: both DLQ entries survive and replay cleanly with a healthy embedder,
    //    producing indexed rows and dense vectors in the target table.
    {
        let store = crate::test_support::open_store(&img);
        let engine = crate::engine::TableEngine::new_for_test(Arc::clone(&store));
        let healthy = AutoRagWorker::new(engine.clone(), Arc::new(MockEmbedder::new(4, false)));

        let dlq_before = healthy.list_dlq(Some(pid), DLQ_PAGE_SIZE, None)?.entries;
        assert_eq!(dlq_before.len(), 2);
        assert_eq!(healthy.stats(pid)?.dlq_count, 2);

        let report = healthy.replay_dlq(Some(pid), 16)?;
        assert_eq!(
            (report.attempted, report.recovered, report.still_failing),
            (2, 2, 0)
        );
        assert!(
            healthy
                .list_dlq(Some(pid), DLQ_PAGE_SIZE, None)?
                .entries
                .is_empty()
        );
        let st = healthy.stats(pid)?;
        assert_eq!(st.dlq_count, 0);
        assert_eq!(st.indexed_objects, 2);
        assert!(st.indexed_chunks >= 2);
        assert!(st.last_error.is_none());

        // Verify BM25 indexed rows for both replayed documents.
        let mut bm25_payload = hybrid_req(table_id, 10);
        bm25_payload.sparse_index = Some("rag_bm25".into());
        bm25_payload.text_query = Some("preserves replayable payloads".into());
        bm25_payload.consistent_read = true;
        let payload_hits = engine.hybrid_query(&bm25_payload)?;
        assert!(
            payload_hits
                .items
                .iter()
                .any(|h| h.key.pk == KeyScalar::String("rag#kb#guides/payload-replay.md".into()))
        );

        let mut bm25_chunks = hybrid_req(table_id, 10);
        bm25_chunks.sparse_index = Some("rag_bm25".into());
        bm25_chunks.text_query = Some("Prechunked Beta".into());
        bm25_chunks.consistent_read = true;
        let chunk_hits = engine.hybrid_query(&bm25_chunks)?;
        assert!(
            chunk_hits
                .items
                .iter()
                .any(|h| h.key.pk == KeyScalar::String("rag#kb#guides/chunks-replay.md".into()))
        );

        assert_replayed_vectors(&engine, st.indexed_chunks)?;
    }

    // 3. Reopen again after replay: cleared DLQ and indexed vectors remain durable on disk.
    let store = crate::test_support::open_store(&img);
    let engine = crate::engine::TableEngine::new_for_test(store);
    let worker = AutoRagWorker::zero_egress(engine.clone());
    assert!(
        worker
            .list_dlq(Some(pid), DLQ_PAGE_SIZE, None)?
            .entries
            .is_empty()
    );
    let st = worker.stats(pid)?;
    assert_eq!(st.indexed_objects, 2);
    assert_replayed_vectors(&engine, st.indexed_chunks)?;
    Ok(())
}
