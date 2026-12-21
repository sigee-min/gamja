//! Durability scale tests for Phase C4 Bucket Auto-Index backfill and crash/restart resume.

use super::{
    AutoRagListedObject, AutoRagObjectReader, AutoRagRuntime, DEFAULT_AUTO_RAG_QUEUE_CAPACITY,
};
use crate::table_runtime::{TableRuntime, TableRuntimeConfig};
use contracts::{
    agent::OnlineGcRequest,
    auto_rag::{BucketAutoIndexPhase, PutBucketAutoIndexReq},
    replication::ReplicaGroupId,
    table::{
        AttributeValue, KeyCondition, PartitionId, PutItemReq, QueryReq, TableId, TableName,
        TablePort,
    },
};
use model::{DatasetId, Error, Result};
use parking_lot::RwLock;
use pool::gc::{OnlineGcConfig, OnlineGcEngine};
use std::{
    collections::BTreeMap,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};
use table::auto_rag::object_partition_key;
use volume::Limits;

type ObjectMap = BTreeMap<(String, String), (String, Vec<u8>)>;

enum ReadFault {
    NotFound,
    Backend(&'static str),
}

struct InMemBucketReader {
    objects: RwLock<ObjectMap>,
    read_faults: RwLock<BTreeMap<(String, String), ReadFault>>,
    list_fault: std::sync::atomic::AtomicU8,
    list_prefixes: RwLock<Vec<String>>,
    max_limit: AtomicUsize,
    authority_dataset: Option<DatasetId>,
}

impl InMemBucketReader {
    fn new() -> Self {
        Self {
            objects: RwLock::new(BTreeMap::new()),
            read_faults: RwLock::new(BTreeMap::new()),
            list_fault: Default::default(),
            list_prefixes: RwLock::new(Vec::new()),
            max_limit: AtomicUsize::new(0),
            authority_dataset: None,
        }
    }

    fn with_authority(dataset: DatasetId) -> Self {
        Self {
            authority_dataset: Some(dataset),
            ..Self::new()
        }
    }

    fn put(&self, bucket: &str, key: &str, etag: &str, body: Vec<u8>) {
        self.objects
            .write()
            .insert((bucket.to_owned(), key.to_owned()), (etag.to_owned(), body));
    }

    fn remove(&self, bucket: &str, key: &str) {
        self.objects
            .write()
            .remove(&(bucket.to_owned(), key.to_owned()));
    }

    fn set_read_fault(&self, bucket: &str, key: &str, fault: ReadFault) {
        self.read_faults
            .write()
            .insert((bucket.to_owned(), key.to_owned()), fault);
    }

    fn clear_read_fault(&self, bucket: &str, key: &str) {
        self.read_faults
            .write()
            .remove(&(bucket.to_owned(), key.to_owned()));
    }
}

impl table::auto_rag::SourceAuthority for InMemBucketReader {
    fn dataset(&self, _bucket: &str) -> Result<DatasetId> {
        self.authority_dataset.ok_or(Error::Unauthorized)
    }

    fn head(&self, dataset: DatasetId, key: &str) -> Result<Option<model::ObjectInfo>> {
        let guard = self.objects.read();
        let Some((etag, body)) = guard.get(&("docs".to_owned(), key.to_owned())) else {
            return Ok(None);
        };
        let digest = blake3::hash(format!("{etag}:{}", body.len()).as_bytes());
        let mut inode_bytes = [0u8; 8];
        inode_bytes.copy_from_slice(&digest.as_bytes()[..8]);
        let mut info = model::ObjectInfo::from_file(
            dataset,
            key.into(),
            model::FileReference {
                export_id: [1; 16],
                inode: u64::from_le_bytes(inode_bytes),
                generation: 1,
                change: 1,
            },
            body.len() as u64,
            None,
            vec![],
            None,
        )?;
        info.version = model::ObjectVersion(*blake3::hash(body).as_bytes());
        Ok(Some(info))
    }

    fn read(&self, info: &model::ObjectInfo) -> Result<(Vec<u8>, String, Option<String>)> {
        let k = ("docs".to_owned(), info.key.clone());
        match self.read_faults.read().get(&k) {
            Some(ReadFault::NotFound) => return Err(Error::NotFound),
            Some(ReadFault::Backend(msg)) => return Err(Error::backend_message(*msg)),
            None => {}
        }
        let guard = self.objects.read();
        let (etag, body) = guard.get(&k).ok_or(Error::NotFound)?;
        Ok((body.clone(), etag.clone(), Some("text/plain".into())))
    }
}

impl AutoRagObjectReader for InMemBucketReader {
    fn verified_owner(
        &self,
        _bucket: &str,
    ) -> Result<Option<(String, contracts::containers::BucketInstance)>> {
        let Some(dataset) = self.authority_dataset else {
            return Err(Error::Unauthorized);
        };
        Ok(Some((
            "local".into(),
            contracts::containers::BucketInstance {
                dataset,
                revision: 1,
                owner_generation: 7,
            },
        )))
    }

    fn authority(self: Arc<Self>) -> Option<Arc<dyn table::auto_rag::SourceAuthority>> {
        self.authority_dataset
            .map(|_| self as Arc<dyn table::auto_rag::SourceAuthority>)
    }

    fn read_object(
        &self,
        bucket: &str,
        key: &str,
        _dataset_hint: Option<DatasetId>,
        max_bytes: u64,
    ) -> Result<Option<Vec<u8>>> {
        let k = (bucket.to_owned(), key.to_owned());
        match self.read_faults.read().get(&k) {
            Some(ReadFault::NotFound) => return Err(Error::NotFound),
            Some(ReadFault::Backend(msg)) => return Err(Error::backend_message(*msg)),
            None => {}
        }
        let guard = self.objects.read();
        let (_, body) = guard.get(&k).ok_or(Error::NotFound)?;
        if body.len() as u64 > max_bytes {
            return Ok(None);
        }
        Ok(Some(body.clone()))
    }

    fn list_objects(
        &self,
        bucket: &str,
        prefix: &str,
        start_after: Option<&str>,
        limit: usize,
    ) -> Result<(Vec<AutoRagListedObject>, Option<String>)> {
        self.list_prefixes.write().push(prefix.to_owned());
        self.max_limit.fetch_max(limit, Ordering::Relaxed);
        match self.list_fault.load(Ordering::Relaxed) {
            1 => return Err(Error::backend_message("list fault")),
            2 => return Ok((Vec::new(), Some(start_after.unwrap_or(prefix).into()))),
            _ => {}
        }
        let guard = self.objects.read();
        let start = match start_after {
            Some(after) if after >= prefix => {
                std::ops::Bound::Excluded((bucket.to_owned(), after.to_owned()))
            }
            _ => std::ops::Bound::Included((bucket.to_owned(), prefix.to_owned())),
        };
        let mut iter = guard
            .range((start, std::ops::Bound::Unbounded))
            .take_while(|((b, k), _)| b == bucket && k.starts_with(prefix));
        let mut out = Vec::with_capacity(limit.min(256));
        for ((_, k), (etag, body)) in iter.by_ref().take(limit) {
            out.push(AutoRagListedObject {
                key: k.clone(),
                etag: etag.clone(),
                size: body.len() as u64,
                content_type: Some("text/plain".into()),
            });
        }
        let next = if iter.next().is_some() {
            out.last().map(|o| o.key.clone())
        } else {
            None
        };
        Ok((out, next))
    }
}

struct SingleNodeFixture {
    owner: Arc<pool::approval::Owner>,
    gc: OnlineGcEngine,
    tr: Arc<TableRuntime>,
}

impl SingleNodeFixture {
    fn create(img: &Path, capacity: u64) -> Result<Self> {
        let limits = Limits::for_memory_budget(128 << 20)?;
        drop(pool::Pool::create_image(img, capacity, limits.clone())?);
        Self::open(img)
    }

    fn open(img: &Path) -> Result<Self> {
        let limits = Limits::for_memory_budget(128 << 20)?;
        let owner = Arc::new(pool::approval::Owner::open_for_serving(
            &[img.to_path_buf()],
            limits,
        )?);
        let gc = OnlineGcEngine::for_runtime(owner.runtime().clone(), OnlineGcConfig::default())?;
        let cfg = TableRuntimeConfig {
            partition_id: PartitionId(1),
            group_id: ReplicaGroupId([7; 16]),
            ..TableRuntimeConfig::default()
        };

        let tr = TableRuntime::open(owner.raw_store(), owner.runtime().clone(), cfg)?;
        Ok(Self { owner, gc, tr })
    }

    fn run_gc(&self) -> Result<()> {
        let batch = self.owner.runtime().checkpoint_batch_limit().max(64);
        while self.owner.runtime().checkpoint(batch)? > 0 {}
        let _ = self.gc.run_once(OnlineGcRequest {
            mark_timeout_ms: 60_000,
            dry_run: false,
        })?;
        Ok(())
    }
}

fn query_doc_chunks(
    port: &dyn TablePort,
    table_id: TableId,
    bucket: &str,
    key: &str,
) -> Result<usize> {
    let pk = object_partition_key(bucket, key);
    let resp = port.query(&QueryReq {
        table_id,
        index_name: None,
        key_condition: KeyCondition {
            expression: "#pk = :pk".into(),
            expr_attr_names: BTreeMap::from([("#pk".into(), "pk".into())]),
            expr_attr_values: BTreeMap::from([(":pk".into(), AttributeValue::S(pk))]),
        },
        filter: None,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
        consistent_read: true,
        scan_index_forward: true,
        limit: 100,
        exclusive_start_key: None,
    })?;
    Ok(resp.items.len())
}

impl AutoRagRuntime {
    fn offline(self) -> Self {
        self.install_provider(
            "local",
            contracts::embedding::EmbeddingProviderSpec::deterministic("local-4d", 4, 42),
        )
        .unwrap();
        self
    }
}

fn put_req(bucket: &str, enabled: bool) -> PutBucketAutoIndexReq {
    PutBucketAutoIndexReq {
        bucket: bucket.into(),
        enabled,
        target_table: None,
        provider_id: None,
        sparse_bm25: Some(true),
        include_prefixes: None,
        include_suffixes: None,
        max_object_bytes: None,
    }
}

const PR_OBJECTS: usize = 289;
const NIGHTLY_OBJECTS: usize = 10_000;

mod scale {
    use super::*;
    #[test]
    fn ac1_backfill_restart_zero_reembeds() -> Result<()> {
        backfill_restart(32, 4, PR_OBJECTS)
    }

    #[test]
    fn reconcile_counts_actual_document_work() -> Result<()> {
        let multi_body = |tag: &str| {
            (0..700)
                .map(|i| format!("{tag}{i}"))
                .collect::<Vec<_>>()
                .join(" ")
                .into_bytes()
        };
        let mark_foreign_chunk = |engine: &table::engine::TableEngine,
                                  tid: TableId,
                                  bucket: &str,
                                  key: &str|
         -> Result<()> {
            let pk = object_partition_key(bucket, key);
            let resp = engine.query(&QueryReq {
                table_id: tid,
                index_name: None,
                key_condition: KeyCondition {
                    expression: "#pk = :pk".into(),
                    expr_attr_names: BTreeMap::from([("#pk".into(), "pk".into())]),
                    expr_attr_values: BTreeMap::from([(":pk".into(), AttributeValue::S(pk))]),
                },
                filter: None,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
                consistent_read: true,
                scan_index_forward: true,
                limit: 100,
                exclusive_start_key: None,
            })?;
            let mut item = resp.items.into_iter().next().expect("chunk exists");
            item.insert(
                "policy_id".into(),
                AttributeValue::S("foreign.policy".into()),
            );
            engine.put_item(&PutItemReq {
                table_id: tid,
                item,
                condition: None,
                return_values: Default::default(),
            })?;
            Ok(())
        };

        // Part 1: non-source reader (vanished key, recorded read failure, multi-chunk,
        // empty-doc update, orphan deletion, and failed orphan deletion).
        {
            let dir = tempfile::tempdir()?;
            let fx = SingleNodeFixture::create(&dir.path().join("reconcile.img"), 2 << 30)?;
            let engine = fx.tr.engine().clone();
            let reader = Arc::new(InMemBucketReader::new());
            let rt = AutoRagRuntime::new(engine.clone(), DEFAULT_AUTO_RAG_QUEUE_CAPACITY).offline();
            rt.attach_object_reader(reader.clone());
            rt.set_reconcile_interval_ms(0);
            let mut req = put_req("docs", true);
            req.provider_id = Some("local-4d".into());
            let st = rt.put_bucket_auto_index(&req)?;
            let tid = engine
                .get_table_schema_by_name(&TableName::parse(&st.target_table)?)?
                .id;
            let worker = rt.zero_egress_worker();

            // Key listed then returns NotFound on read -> 0 work, no DLQ, no index record.
            reader.put(
                "docs",
                "vanished.txt",
                "e-van",
                b"gone before read".to_vec(),
            );
            reader.set_read_fault("docs", "vanished.txt", ReadFault::NotFound);
            let r = rt.reconcile_bucket_auto_index("docs")?;
            assert_eq!(
                r.enqueued_missing_or_stale, 0,
                "vanished key counted as repaired"
            );
            assert_eq!(r.deleted_orphans, 0);
            assert!(r.reconciled_at_ms > 0);
            assert_eq!(
                worker.get_bucket_job("docs")?.unwrap().last_reconciled_ms,
                Some(r.reconciled_at_ms)
            );
            assert!(
                worker
                    .get_index_record_for_generation(
                        "bucket.docs",
                        r.generation,
                        "docs",
                        "vanished.txt"
                    )?
                    .is_none()
            );
            assert!(
                rt.list_dlq(Some("bucket.docs"), 10, None)?
                    .entries
                    .is_empty()
            );
            reader.remove("docs", "vanished.txt");
            reader.clear_read_fault("docs", "vanished.txt");

            // Recorded read failure -> 0 work, 1 DLQ entry, no index record.
            reader.put("docs", "read-err.txt", "e-err", b"boom".to_vec());
            reader.set_read_fault("docs", "read-err.txt", ReadFault::Backend("read boom"));
            let r = rt.reconcile_bucket_auto_index("docs")?;
            assert_eq!(
                r.enqueued_missing_or_stale, 0,
                "recorded read failure counted as repaired"
            );
            assert_eq!(r.deleted_orphans, 0);
            assert!(
                worker
                    .get_index_record_for_generation(
                        "bucket.docs",
                        r.generation,
                        "docs",
                        "read-err.txt"
                    )?
                    .is_none()
            );
            let dlq = rt.list_dlq(Some("bucket.docs"), 10, None)?;
            assert_eq!(dlq.entries.len(), 1);
            assert_eq!(dlq.entries[0].object_key, "read-err.txt");
            reader.remove("docs", "read-err.txt");
            reader.clear_read_fault("docs", "read-err.txt");

            // Real multi-chunk document counted once per document, not per chunk.
            reader.put("docs", "multi.txt", "e-m1", multi_body("alpha"));
            let r = rt.reconcile_bucket_auto_index("docs")?;
            assert_eq!(r.enqueued_missing_or_stale, 1);
            assert_eq!(r.deleted_orphans, 0);
            assert!(query_doc_chunks(&engine, tid, "docs", "multi.txt")? >= 2);
            assert!(
                worker
                    .get_index_record_for_generation(
                        "bucket.docs",
                        r.generation,
                        "docs",
                        "multi.txt"
                    )?
                    .is_some()
            );

            // Successful empty-document insert counts as 1 document.
            reader.put("docs", "empty.txt", "e-empty", Vec::new());
            let r = rt.reconcile_bucket_auto_index("docs")?;
            assert_eq!(r.enqueued_missing_or_stale, 1);
            assert_eq!(r.deleted_orphans, 0);
            assert_eq!(query_doc_chunks(&engine, tid, "docs", "empty.txt")?, 0);
            assert!(
                worker
                    .get_index_record_for_generation(
                        "bucket.docs",
                        r.generation,
                        "docs",
                        "empty.txt"
                    )?
                    .is_some()
            );

            // Existing multi-chunk document updated to empty counts as 1 document.
            reader.put("docs", "multi.txt", "e-m2", Vec::new());
            let r = rt.reconcile_bucket_auto_index("docs")?;
            assert_eq!(r.enqueued_missing_or_stale, 1);
            assert_eq!(r.deleted_orphans, 0);
            assert_eq!(query_doc_chunks(&engine, tid, "docs", "multi.txt")?, 0);

            // Orphan deletion removes index record and reports 1.
            reader.remove("docs", "multi.txt");
            let r = rt.reconcile_bucket_auto_index("docs")?;
            assert_eq!(r.enqueued_missing_or_stale, 0);
            assert_eq!(r.deleted_orphans, 1);
            assert!(
                worker
                    .get_index_record_for_generation(
                        "bucket.docs",
                        r.generation,
                        "docs",
                        "multi.txt"
                    )?
                    .is_none()
            );

            // Failed orphan deletion records DLQ, leaves index intact, reports 0.
            reader.put("docs", "orphan-fail.txt", "e-of", b"owned doc".to_vec());
            let r = rt.reconcile_bucket_auto_index("docs")?;
            assert_eq!(r.enqueued_missing_or_stale, 1);
            mark_foreign_chunk(&engine, tid, "docs", "orphan-fail.txt")?;
            reader.remove("docs", "orphan-fail.txt");
            let r = rt.reconcile_bucket_auto_index("docs")?;
            assert_eq!(r.enqueued_missing_or_stale, 0);
            assert_eq!(
                r.deleted_orphans, 0,
                "failed orphan delete counted as deleted"
            );
            assert!(
                worker
                    .get_index_record_for_generation(
                        "bucket.docs",
                        r.generation,
                        "docs",
                        "orphan-fail.txt"
                    )?
                    .is_some()
            );
            let dlq = rt.list_dlq(Some("bucket.docs"), 10, None)?;
            assert_eq!(dlq.entries.len(), 2);
            assert!(
                dlq.entries
                    .iter()
                    .any(|e| e.object_key == "orphan-fail.txt")
            );
        }

        // Part 2: source-backed reader (unchanged replay with matching ETag, matching-ETag
        // multi-chunk repair, unchanged empty replay, source read failure, orphan deletion).
        {
            let dir = tempfile::tempdir()?;
            let fx = SingleNodeFixture::create(&dir.path().join("reconcile-src.img"), 2 << 30)?;
            let engine = fx.tr.engine().clone();
            let reader = Arc::new(InMemBucketReader::with_authority(DatasetId(42)));
            let rt = AutoRagRuntime::new(engine.clone(), DEFAULT_AUTO_RAG_QUEUE_CAPACITY).offline();
            rt.attach_object_reader(reader.clone());
            rt.set_reconcile_interval_ms(0);
            let mut req = put_req("docs", true);
            req.provider_id = Some("local-4d".into());
            let st = rt.put_bucket_auto_index(&req)?;
            let tid = engine
                .get_table_schema_by_name(&TableName::parse(&st.target_table)?)?
                .id;
            let worker = rt.zero_egress_worker();

            reader.put("docs", "src-multi.txt", "same-etag", multi_body("beta"));
            reader.put("docs", "src-empty.txt", "empty-etag", Vec::new());
            let r = rt.reconcile_bucket_auto_index("docs")?;
            assert_eq!(r.enqueued_missing_or_stale, 2);
            assert_eq!(r.deleted_orphans, 0);
            assert!(query_doc_chunks(&engine, tid, "docs", "src-multi.txt")? >= 2);

            // Unchanged source replay must report 0 even though Equal inspects source.
            let r = rt.reconcile_bucket_auto_index("docs")?;
            assert_eq!(
                r.enqueued_missing_or_stale, 0,
                "unchanged source replay counted as work"
            );
            assert_eq!(r.deleted_orphans, 0);
            assert!(
                rt.list_dlq(Some("bucket.docs"), 10, None)?
                    .entries
                    .is_empty()
            );

            // Same ETag with changed multi-chunk body still triggers source check & counts 1.
            reader.put("docs", "src-multi.txt", "same-etag", multi_body("gamma"));
            let r = rt.reconcile_bucket_auto_index("docs")?;
            assert_eq!(r.enqueued_missing_or_stale, 1);
            assert_eq!(r.deleted_orphans, 0);
            assert!(query_doc_chunks(&engine, tid, "docs", "src-multi.txt")? >= 2);

            // Source read failure recorded via process_event_for_generation -> 0 work, 1 DLQ.
            reader.put("docs", "src-fail.txt", "e-sf", b"source fail".to_vec());
            reader.set_read_fault("docs", "src-fail.txt", ReadFault::Backend("src boom"));
            let r = rt.reconcile_bucket_auto_index("docs")?;
            assert_eq!(
                r.enqueued_missing_or_stale, 0,
                "source failure counted as repaired"
            );
            assert_eq!(r.deleted_orphans, 0);
            let dlq = rt.list_dlq(Some("bucket.docs"), 10, None)?;
            assert_eq!(dlq.entries.len(), 1);
            assert_eq!(dlq.entries[0].object_key, "src-fail.txt");
            reader.remove("docs", "src-fail.txt");
            reader.clear_read_fault("docs", "src-fail.txt");

            // Empty-doc orphan removal counts 1 and clears index record.
            reader.remove("docs", "src-empty.txt");
            let r = rt.reconcile_bucket_auto_index("docs")?;
            assert_eq!(r.enqueued_missing_or_stale, 0);
            assert_eq!(r.deleted_orphans, 1);
            assert!(
                worker
                    .get_index_record_for_generation(
                        "bucket.docs",
                        r.generation,
                        "docs",
                        "src-empty.txt"
                    )?
                    .is_none()
            );

            // Failed source-backed orphan delete leaves index intact and reports 0.
            mark_foreign_chunk(&engine, tid, "docs", "src-multi.txt")?;
            reader.remove("docs", "src-multi.txt");
            let r = rt.reconcile_bucket_auto_index("docs")?;
            assert_eq!(r.enqueued_missing_or_stale, 0);
            assert_eq!(
                r.deleted_orphans, 0,
                "failed source orphan delete counted as deleted"
            );
            assert!(
                worker
                    .get_index_record_for_generation(
                        "bucket.docs",
                        r.generation,
                        "docs",
                        "src-multi.txt"
                    )?
                    .is_some()
            );
            assert_eq!(rt.list_dlq(Some("bucket.docs"), 10, None)?.entries.len(), 2);
        }

        Ok(())
    }

    #[test]
    #[ignore = "heavy: full bucket backfill"]
    fn ac1_backfill_10k_objects_and_crash_restart_resume_zero_reembeds() -> Result<()> {
        backfill_restart(contracts::MAX_OBJECT_BATCH, 32, NIGHTLY_OBJECTS)
    }

    #[test]
    fn ordered_policy_ranges_parity_faults_and_generation_race() -> Result<()> {
        use contracts::{auto_rag::AutoRagPolicy, embedding::EmbeddingProviderSpec as Spec};
        let dir = tempfile::tempdir()?;
        let img = dir.path().join("ranges.img");
        let r = Arc::new(InMemBucketReader::new());
        for (k, b) in [
            ("a/1.txt", "a1"),
            ("a/2.bin", "sk"),
            ("a/3.bin", "sk"),
            ("a/sub/4.txt", "a4"),
            ("a/big.txt", "0123456789012345"),
            ("docs/0.txt", "d0"),
            ("docs/api/1.txt", "d1"),
            ("docs/api/2.txt", "d2"),
            ("logs/0.txt", "l0"),
            ("z/1.txt", "z1"),
            ("문서/1.txt", "u1"),
        ] {
            r.put("docs", k, &format!("e-{k}"), b.as_bytes().to_vec());
        }
        let open = |create| -> Result<_> {
            let fx = if create {
                SingleNodeFixture::create(&img, 1 << 30)?
            } else {
                SingleNodeFixture::open(&img)?
            };
            let rt = AutoRagRuntime::new(fx.tr.engine().clone(), DEFAULT_AUTO_RAG_QUEUE_CAPACITY)
                .offline();
            rt.install_provider("local", Spec::deterministic("local-8d", 8, 99))?;
            rt.attach_object_reader(r.clone());
            rt.set_reconcile_interval_ms(0);
            Ok((fx, rt))
        };
        let oracle = |p: &AutoRagPolicy| -> Vec<String> {
            r.objects
                .read()
                .iter()
                .filter(|((b, k), (_, v))| {
                    b == "docs" && v.len() as u64 <= p.max_object_bytes && p.matches_object(b, k)
                })
                .map(|((_, k), _)| k.clone())
                .collect()
        };
        let indexed = |w: &table::auto_rag::AutoRagWorker, g| -> Result<Vec<String>> {
            Ok(w.list_indexed_docs_page("bucket.docs", g, None, 128)?
                .into_iter()
                .map(|(k, _)| k)
                .collect())
        };
        let (fx, rt) = open(true)?;
        let mut req = put_req("docs", true);
        (req.provider_id, req.include_suffixes, req.max_object_bytes) =
            (Some("local-4d".into()), Some(vec![".txt".into()]), Some(8));
        rt.put_bucket_auto_index(&req)?;
        let w = rt.zero_egress_worker();
        for (m, inc, want) in [
            ("", &[][..], &[""][..]),
            ("docs/", &["other/"], &[]),
            (
                "",
                &["z/", "a/", "a/sub/", "a/", "문서/"],
                &["a/", "z/", "문서/"],
            ),
            ("docs/", &["do", "docs/api/", "other/"], &["docs/"]),
        ] {
            let prev = rt.get_policy("bucket.docs")?.unwrap();
            let mut pol = prev.clone();
            (pol.prefix_filter, pol.include_prefixes) =
                (m.into(), inc.iter().map(|s| (*s).into()).collect());
            w.replace_policy(&pol, Some(&prev))?;
            r.list_prefixes.write().clear();
            let rep = rt.reconcile_bucket_auto_index("docs")?;
            let mut seen = r.list_prefixes.read().clone();
            seen.sort();
            seen.dedup();
            assert_eq!(seen, want);
            assert_eq!(indexed(&w, 0)?, oracle(&pol));
            if want == ["a/", "z/", "문서/"] {
                for f in [1, 2] {
                    r.list_fault.store(f, Ordering::Relaxed);
                    assert!(rt.reconcile_bucket_auto_index("docs").is_err());
                }
                r.list_fault.store(0, Ordering::Relaxed);
                assert_eq!(
                    w.get_bucket_job("docs")?.unwrap().last_reconciled_ms,
                    Some(rep.reconciled_at_ms)
                );
                r.put("docs", "a/1.txt", "e-stale", b"new".to_vec());
                r.put("docs", "문서/1.txt", "e-big", b"0123456789".to_vec());
                assert_eq!(
                    (
                        rt.reconcile_bucket_auto_index("docs")?.deleted_orphans,
                        indexed(&w, 0)?
                    ),
                    (1, oracle(&pol))
                );
            }
        }
        let prev = rt.get_policy("bucket.docs")?.unwrap();
        let mut pol = prev.clone();
        (pol.prefix_filter, pol.include_prefixes) = ("".into(), vec!["a/".into(), "docs/".into()]);
        w.replace_policy(&pol, Some(&prev))?;
        let mut job = w.get_bucket_job("docs")?.unwrap();
        (job.backfill_done, job.backfill_cursor_after_key) = (false, None);
        w.put_bucket_job(&job)?;
        assert!(rt.step_bucket_jobs(2)? > 0);
        drop((w, rt, fx));
        let (fx, rt) = open(false)?;
        let w = rt.zero_egress_worker();
        while rt.step_bucket_jobs(500)? > 0 {}
        assert_eq!(indexed(&w, 0)?, oracle(&pol));
        assert!(r.max_limit.load(Ordering::Relaxed) <= contracts::MAX_OBJECT_BATCH);
        (req.include_prefixes, req.provider_id) =
            (Some(pol.include_prefixes.clone()), Some("local-8d".into()));
        rt.put_bucket_auto_index(&req)?;
        r.list_prefixes.write().clear();
        assert!(rt.step_bucket_jobs(2)? > 0);
        r.put("docs", "a/1.txt", "e-race", b"v2".to_vec());
        w.mark_generation_dirty("bucket.docs", 1, "a/1.txt")?;
        for f in [1, 2] {
            r.list_fault.store(f, Ordering::Relaxed);
            assert!(rt.step_bucket_jobs(2).is_err());
            assert_eq!(rt.get_bucket_auto_index("docs")?.generation, 0);
        }
        r.list_fault.store(0, Ordering::Relaxed);
        while rt.step_bucket_jobs(2)? > 0 {}
        let done = rt.get_bucket_auto_index("docs")?;
        assert_eq!(
            (done.generation, done.state, indexed(&w, 1)?),
            (1, BucketAutoIndexPhase::Ready, oracle(&pol))
        );
        assert!(r.list_prefixes.read().iter().all(|p| !p.is_empty()));
        assert_eq!(
            w.get_index_record_for_generation("bucket.docs", 1, "docs", "a/1.txt")?
                .and_then(|x| x.source_etag),
            Some("e-race".into())
        );
        let tid = fx
            .tr
            .engine()
            .get_table_schema_by_name(&TableName::parse(&done.target_table)?)?
            .id;
        assert_eq!(query_doc_chunks(fx.tr.engine(), tid, "docs", "a/1.txt")?, 1);
        Ok(())
    }
}

fn check_embeddings(objects: usize, calls: usize) -> std::result::Result<(), usize> {
    if objects == calls { Ok(()) } else { Err(calls) }
}

fn backfill_restart(page: usize, steps: usize, total: usize) -> Result<()> {
    let interrupted = page * steps;
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("ac1.img");
    let reader = Arc::new(InMemBucketReader::new());
    for i in 0..total {
        let key = format!("doc-{i:05}.txt");
        let etag = format!("etag-{i:05}");
        let body = format!("gamja document number {i} content alpha beta").into_bytes();
        reader.put("docs", &key, &etag, body);
    }

    let embed_calls = Arc::new(AtomicUsize::new(0));
    let mut req = put_req("docs", true);
    req.provider_id = Some("local-4d".into());
    req.sparse_bm25 = Some(false);

    // Phase 1: create store, enable toggle, backfill partway, then simulate crash/restart.
    let target_table_name;
    {
        let fx = SingleNodeFixture::create(&img, 16 << 30)?;
        let rt =
            AutoRagRuntime::new(fx.tr.engine().clone(), DEFAULT_AUTO_RAG_QUEUE_CAPACITY).offline();
        rt.attach_object_reader(reader.clone());
        rt.calls.store(Some(Arc::clone(&embed_calls)));
        rt.set_backfill_concurrency(4);
        rt.set_reconcile_interval_ms(0);

        let st = rt.put_bucket_auto_index(&req)?;
        assert_eq!(st.state, BucketAutoIndexPhase::Backfilling);
        target_table_name = st.target_table.clone();

        for step in 0..steps {
            rt.step_bucket_jobs(page)?;
            if step % 2 == 1 {
                fx.run_gc()?;
            }
        }
        let mid = rt.get_bucket_auto_index("docs")?;
        assert_eq!(
            mid.failed,
            0,
            "unexpected backfill failures: first dlq={:?}",
            rt.list_dlq(Some("bucket.docs"), 1, None)?.entries.first()
        );
        assert_eq!(mid.state, BucketAutoIndexPhase::Backfilling);
        assert_eq!(mid.indexed, interrupted as u64);
        assert_eq!(embed_calls.load(Ordering::Relaxed), interrupted);
    }

    // Phase 2: reopen from disk and resume without re-embedding the checkpointed prefix.
    let fx = SingleNodeFixture::open(&img)?;
    let engine = fx.tr.engine().clone();
    let rt = AutoRagRuntime::new(engine.clone(), DEFAULT_AUTO_RAG_QUEUE_CAPACITY).offline();
    rt.attach_object_reader(reader.clone());
    rt.calls.store(Some(Arc::clone(&embed_calls)));
    rt.set_backfill_concurrency(4);
    rt.set_reconcile_interval_ms(0);

    let mut post_steps = 0usize;
    while rt.step_bucket_jobs(page)? > 0 {
        post_steps += 1;
        if post_steps.is_multiple_of(2) {
            fx.run_gc()?;
        }
    }
    let done = rt.get_bucket_auto_index("docs")?;
    assert_eq!(done.state, BucketAutoIndexPhase::Ready);
    assert_eq!(done.indexed, total as u64);
    assert_eq!(done.failed, 0);
    assert_eq!(done.pending, 0);

    let check = || check_embeddings(total, embed_calls.load(Ordering::Relaxed));
    assert_eq!(check(), Ok(()), "unexpected backfill embedding count");

    let tid = engine
        .get_table_schema_by_name(&TableName::parse(&target_table_name)?)?
        .id;
    for index in [0, interrupted - 1, interrupted, total - 1] {
        let key = format!("doc-{index:05}.txt");
        assert_eq!(query_doc_chunks(&engine, tid, "docs", &key)?, 1);
    }
    let policy = rt.get_policy("bucket.docs")?.unwrap();
    let registry = super::registry::EmbedderRegistry {
        runtime: &rt,
        policy: &policy,
    };
    let embedder = registry.resolve("local", "local-4d")?;
    let vectors = embedder.embed(&["gamja document number 0 content alpha beta"])?;
    embed_calls.fetch_add(vectors.len(), Ordering::Relaxed);
    assert_eq!(check(), Err(total + 1));
    Ok(())
}
