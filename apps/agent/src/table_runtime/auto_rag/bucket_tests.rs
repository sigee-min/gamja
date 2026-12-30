//! Durability scale tests for Phase C4 Bucket Auto-Index backfill and crash/restart resume.

use super::{
    AutoRagListedObject, AutoRagObjectReader, AutoRagRuntime, DEFAULT_AUTO_RAG_QUEUE_CAPACITY,
};
use crate::table_runtime::{TableRuntime, TableRuntimeConfig};
use contracts::{
    agent::OnlineGcRequest,
    auto_rag::{AutoRagPolicy, BucketAutoIndexPhase, PutBucketAutoIndexReq},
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
    collections::{BTreeMap, BTreeSet},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};
use table::auto_rag::{AutoRagWorker, object_partition_key};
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
    list_prefixes: RwLock<BTreeSet<String>>,
    list_buckets: RwLock<Vec<String>>,
    max_limit: AtomicUsize,
    read_calls: AtomicUsize,
    max_read_bytes: AtomicU64,
    authority_dataset: Option<DatasetId>,
}

impl InMemBucketReader {
    fn new() -> Self {
        Self {
            objects: RwLock::new(BTreeMap::new()),
            read_faults: RwLock::new(BTreeMap::new()),
            list_fault: Default::default(),
            list_prefixes: RwLock::new(BTreeSet::new()),
            list_buckets: RwLock::new(Vec::new()),
            max_limit: AtomicUsize::new(0),
            read_calls: AtomicUsize::new(0),
            max_read_bytes: AtomicU64::new(0),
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
    fn dataset(&self, bucket: &str) -> Result<DatasetId> {
        match (self.authority_dataset, bucket) {
            (None, _) => Err(Error::Unauthorized),
            (Some(_), "b-alpha") => Ok(DatasetId(1)),
            (Some(_), "b-beta") => Ok(DatasetId(2)),
            (Some(ds), _) => Ok(ds),
        }
    }

    fn head(&self, dataset: DatasetId, key: &str) -> Result<Option<model::ObjectInfo>> {
        let bucket = ["b-alpha", "b-beta", "docs"][dataset.0.saturating_sub(1).min(2) as usize];
        let guard = self.objects.read();
        let Some((etag, body)) = guard.get(&(bucket.to_owned(), key.to_owned())) else {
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
        let b = ["b-alpha", "b-beta", "docs"][info.dataset_id.0.saturating_sub(1).min(2) as usize];
        let k = (b.to_owned(), info.key.clone());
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
        bucket: &str,
    ) -> Result<Option<(String, contracts::containers::BucketInstance)>> {
        let dataset = table::auto_rag::SourceAuthority::dataset(self, bucket)?;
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
        self.read_calls.fetch_add(1, Ordering::Relaxed);
        self.max_read_bytes.fetch_max(max_bytes, Ordering::Relaxed);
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
        self.list_prefixes.write().insert(prefix.to_owned());
        self.list_buckets.write().push(bucket.to_owned());
        self.max_limit.fetch_max(limit, Ordering::Relaxed);
        let fault = self.list_fault.load(Ordering::Relaxed);
        match fault {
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
        let take = if fault == 3 { limit.min(1) } else { limit };
        let mut out = Vec::with_capacity(take.min(256));
        for ((_, k), (etag, body)) in iter.by_ref().take(take) {
            out.push(AutoRagListedObject {
                key: k.clone(),
                etag: etag.clone(),
                size: body.len() as u64,
                content_type: Some("text/plain".into()),
            });
        }
        let next = if fault == 3 {
            iter.last().map(|((_, k), _)| k.clone())
        } else if iter.next().is_some() {
            out.last().map(|o| o.key.clone())
        } else {
            None
        };
        Ok((out, next))
    }
}

struct SingleNodeFixture {
    _workers: crate::lifecycle::ApprovalWorkers,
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
        let _workers = crate::lifecycle::ApprovalWorkers::start(&[(&owner, 1)])?;
        let gc = OnlineGcEngine::for_runtime(owner.runtime().clone(), OnlineGcConfig::default())?;
        let cfg = TableRuntimeConfig {
            partition_id: PartitionId(1),
            group_id: ReplicaGroupId([7; 16]),
            ..TableRuntimeConfig::default()
        };

        let tr = TableRuntime::open(owner.raw_store(), owner.runtime().clone(), cfg)?;
        Ok(Self {
            _workers,
            owner,
            gc,
            tr,
        })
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

    fn runtime(&self, reader: Arc<InMemBucketReader>) -> AutoRagRuntime {
        let rt = AutoRagRuntime::new(self.tr.engine().clone(), DEFAULT_AUTO_RAG_QUEUE_CAPACITY)
            .offline();
        rt.attach_object_reader(reader);
        rt.set_reconcile_interval_ms(0);
        rt
    }

    fn table_id(&self, name: &str) -> Result<TableId> {
        let tbl = TableName::parse(name)?;
        Ok(self.tr.engine().get_table_schema_by_name(&tbl)?.id)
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
        selection: Default::default(),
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
        provider_id: Some("local-4d".into()),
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
                selection: Default::default(),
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
            let rt = fx.runtime(reader.clone());
            let req = put_req("docs", true);
            let st = rt.put_bucket_auto_index(&req)?;
            let tid = fx.table_id(&st.target_table)?;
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
            let clean_ts = r.reconciled_at_ms;
            reader.remove("docs", "vanished.txt");
            reader.clear_read_fault("docs", "vanished.txt");

            // Recorded read failure -> error, unchanged timestamp, good work survives, 1 DLQ.
            reader.put("docs", "read-err.txt", "e-err", b"boom".to_vec());
            reader.put("docs", "z-ok.txt", "e-zok", b"survives".to_vec());
            reader.set_read_fault("docs", "read-err.txt", ReadFault::Backend("read boom"));
            assert!(
                rt.reconcile_bucket_auto_index("docs").is_err(),
                "recorded read failure returned false success"
            );
            assert_eq!(
                worker.get_bucket_job("docs")?.unwrap().last_reconciled_ms,
                Some(clean_ts)
            );
            assert!(
                worker
                    .get_index_record_for_generation("bucket.docs", 0, "docs", "read-err.txt")?
                    .is_none()
            );
            assert!(
                worker
                    .get_index_record_for_generation("bucket.docs", 0, "docs", "z-ok.txt")?
                    .is_some()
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

            // Failed orphan deletion -> error, unchanged timestamp, DLQ, index intact.
            reader.put("docs", "orphan-fail.txt", "e-of", b"owned doc".to_vec());
            let r = rt.reconcile_bucket_auto_index("docs")?;
            assert_eq!(r.enqueued_missing_or_stale, 1);
            let ok_ts = r.reconciled_at_ms;
            mark_foreign_chunk(&engine, tid, "docs", "orphan-fail.txt")?;
            reader.remove("docs", "orphan-fail.txt");
            assert!(
                rt.reconcile_bucket_auto_index("docs").is_err(),
                "failed orphan delete returned false success"
            );
            assert_eq!(
                worker.get_bucket_job("docs")?.unwrap().last_reconciled_ms,
                Some(ok_ts)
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
            let rt = fx.runtime(reader.clone());
            let req = put_req("docs", true);
            let st = rt.put_bucket_auto_index(&req)?;
            let tid = fx.table_id(&st.target_table)?;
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
            let clean_ts = r.reconciled_at_ms;

            // Source read failure -> error, unchanged timestamp, good work survives, 1 DLQ.
            reader.put("docs", "src-fail.txt", "e-sf", b"source fail".to_vec());
            reader.put("docs", "z-src-ok.txt", "e-zs", b"survives".to_vec());
            reader.set_read_fault("docs", "src-fail.txt", ReadFault::Backend("src boom"));
            assert!(
                rt.reconcile_bucket_auto_index("docs").is_err(),
                "source failure returned false success"
            );
            assert_eq!(
                worker.get_bucket_job("docs")?.unwrap().last_reconciled_ms,
                Some(clean_ts)
            );
            assert!(
                worker
                    .get_index_record_for_generation("bucket.docs", 0, "docs", "z-src-ok.txt")?
                    .is_some()
            );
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
            let ok_ts = r.reconciled_at_ms;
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

            // Failed source-backed orphan delete -> error, unchanged timestamp, index intact.
            mark_foreign_chunk(&engine, tid, "docs", "src-multi.txt")?;
            reader.remove("docs", "src-multi.txt");
            assert!(
                rt.reconcile_bucket_auto_index("docs").is_err(),
                "failed source orphan delete returned false success"
            );
            assert_eq!(
                worker.get_bucket_job("docs")?.unwrap().last_reconciled_ms,
                Some(ok_ts)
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
        let dir = tempfile::tempdir()?;
        let (img, r) = (dir.path().join("r.img"), Arc::new(InMemBucketReader::new()));
        for k in "a/1.txt a/2.bin a/3.bin a/sub/4.txt docs/0.txt docs/api/1.txt docs/api/2.txt logs/0.txt z/1.txt 문서/1.txt".split(' ') {
            r.put("docs", k, &format!("e-{k}"), b"ok".to_vec());
        }
        r.put("docs", "a/big.txt", "e-big", vec![b'x'; 16]);
        let check = |w: &AutoRagWorker, g, p: &AutoRagPolicy| -> Result<()> {
            let mut exp = Vec::new();
            for ((b, k), (_, v)) in r.objects.read().iter() {
                if v.len() as u64 <= p.max_object_bytes && p.matches_object(b, k) {
                    exp.push(k.clone());
                }
            }
            let got = w.list_indexed_docs_page("bucket.docs", g, None, 128)?;
            assert_eq!(got.into_iter().map(|x| x.0).collect::<Vec<_>>(), exp);
            Ok(())
        };
        let fx = SingleNodeFixture::create(&img, 1 << 30)?;
        let rt = fx.runtime(r.clone());
        let mut req = put_req("docs", true);
        (req.include_suffixes, req.max_object_bytes) = (Some(vec![".txt".into()]), Some(8));
        rt.put_bucket_auto_index(&req)?;
        let w = rt.zero_egress_worker();
        let (mut pol, mut rep) = (rt.get_policy("bucket.docs")?.unwrap(), None);
        for (m, inc, want) in [
            ("", "", &[""][..]),
            ("docs/", "other/", &[]),
            ("docs/", "do,docs/api/,other/", &["docs/"]),
            ("", "z/,a/,a/sub/,a/,문서/", &["a/", "z/", "문서/"]),
        ] {
            let prev = pol.clone();
            pol.prefix_filter = m.into();
            let inc = inc.split(',').filter(|s| !s.is_empty());
            pol.include_prefixes = inc.map(Into::into).collect();
            w.replace_policy(&pol, Some(&prev))?;
            rep = Some(rt.reconcile_bucket_auto_index("docs")?.reconciled_at_ms);
            let seen = std::mem::take(&mut *r.list_prefixes.write());
            assert!(seen.iter().map(String::as_str).eq(want.iter().copied()));
            check(&w, 0, &pol)?;
        }
        let set_fault = |v| r.list_fault.store(v, Ordering::Relaxed);
        for f in [1, 2, 3] {
            set_fault(f);
            let err = rt.reconcile_bucket_auto_index("docs").unwrap_err();
            assert_eq!(matches!(err, Error::Corruption(_)), f > 1);
            check(&w, 0, &pol)?;
        }
        set_fault(0);
        assert_eq!(w.get_bucket_job("docs")?.unwrap().last_reconciled_ms, rep);
        r.put("docs", "a/1.txt", "e-stale", b"new".to_vec());
        r.put("docs", "문서/1.txt", "e-big", vec![b'x'; 10]);
        assert_eq!(rt.reconcile_bucket_auto_index("docs")?.deleted_orphans, 1);
        check(&w, 0, &pol)?;
        let mut job = w.get_bucket_job("docs")?.unwrap();
        (job.backfill_done, job.backfill_cursor_after_key) = (false, None);
        w.put_bucket_job(&job)?;
        assert!(rt.step_bucket_jobs(2)? > 0);
        drop((w, rt, fx));
        let fx = SingleNodeFixture::open(&img)?;
        let rt = fx.runtime(r.clone());
        let spec = contracts::embedding::EmbeddingProviderSpec::deterministic("local-8d", 8, 99);
        rt.install_provider("local", spec)?;
        let w = rt.zero_egress_worker();
        while rt.step_bucket_jobs(500)? > 0 {}
        check(&w, 0, &pol)?;
        assert!(r.max_limit.load(Ordering::Relaxed) <= contracts::MAX_OBJECT_BATCH);
        (req.include_prefixes, req.provider_id) =
            (Some(pol.include_prefixes.clone()), Some("local-8d".into()));
        rt.put_bucket_auto_index(&req)?;
        assert!(rt.step_bucket_jobs(2)? > 0);
        let cur = || -> Result<Option<String>> {
            Ok(w.get_bucket_job("docs")?
                .unwrap()
                .pending_generation
                .unwrap()
                .cursor_after_key)
        };
        assert_eq!(cur()?, Some("a/2.bin".into()));
        r.put("docs", "a/1.txt", "e-race", b"v2".to_vec());
        w.mark_generation_dirty("bucket.docs", 1, "a/1.txt")?;
        for f in [1, 2, 3] {
            set_fault(f);
            let err = rt.step_bucket_jobs(2).unwrap_err();
            assert_eq!(matches!(err, Error::Corruption(_)), f > 1);
            assert_eq!(rt.get_bucket_auto_index("docs")?.generation, 0);
            assert_eq!(cur()?, Some("a/2.bin".into()));
        }
        set_fault(0);
        while rt.step_bucket_jobs(2)? > 0 {}
        let done = rt.get_bucket_auto_index("docs")?;
        assert_eq!(done.generation, 1);
        assert_eq!(done.state, BucketAutoIndexPhase::Ready);
        check(&w, 1, &pol)?;
        assert!(!r.list_prefixes.read().contains(""));
        let rec = w.get_index_record_for_generation("bucket.docs", 1, "docs", "a/1.txt")?;
        assert_eq!(rec.and_then(|x| x.source_etag), Some("e-race".into()));
        let tid = fx.table_id(&done.target_table)?;
        assert_eq!(query_doc_chunks(fx.tr.engine(), tid, "docs", "a/1.txt")?, 1);
        Ok(())
    }

    #[test]
    fn interleaved_resumable_reconcile_across_buckets() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let img = dir.path().join("ir.img");
        let r = Arc::new(InMemBucketReader::with_authority(DatasetId(42)));
        let (al, bt) = ("b-alpha", "b-beta");
        let req = |b: &str, pid: Option<&str>| PutBucketAutoIndexReq {
            provider_id: pid.map(Into::into),
            include_prefixes: Some(["a0/", "a1/", "a2/", "docs/"].map(Into::into).into()),
            include_suffixes: Some(vec![".txt".into()]),
            max_object_bytes: Some(64),
            ..put_req(b, true)
        };
        let put =
            |b: &str, k: &str, e: &str, v: &[u8]| r.put(b, &format!("docs/{k}.txt"), e, v.into());
        let job = |w: &AutoRagWorker, b| Ok::<_, Error>(w.get_bucket_job(b)?.unwrap());
        let fx = SingleNodeFixture::create(&img, 1 << 30)?;
        let rt = fx.runtime(r.clone());
        let w = rt.zero_egress_worker();
        for b in [al, bt] {
            for k in ["d0", "d1", "d2", "d3", "orphan"] {
                put(b, k, &format!("e-{k}"), b"d");
            }
            put(b, "stale", "e-old", b"o");
            put(b, "big", "e-big", &[b'x'; 80]);
            rt.put_bucket_auto_index(&req(b, None))?;
            rt.reconcile_bucket_auto_index(b)?;
            r.remove(b, "docs/orphan.txt");
            for k in ["stale", "extra"] {
                put(b, k, &format!("e-{k}"), b"n");
            }
            let mut j = job(&w, b)?;
            (j.backfill_done, j.last_reconciled_ms) = (true, Some(0));
            w.put_bucket_job(&j)?;
        }
        rt.set_reconcile_interval_ms(1_000);
        r.list_buckets.write().clear();
        let ev: contracts::events::CloudEvent = serde_json::from_str(r#"{"specversion":"1.0","id":"l","source":"g","type":"io.gamja.storage.object.put","time_ms":1,"subject":"b-alpha/docs/live.txt","severity":"info","data":{"bucket":"b-alpha","key":"docs/live.txt","etag":"e-live"}}"#).unwrap();
        for (tag, mode, want, pn) in [
            ("rr-t1", 0, Some((al, true)), 0),
            ("live-t2", 1, Some((bt, false)), 1),
            ("rebind", 2, Some((al, true)), 1),
            ("fault", 3, None, 1),
        ] {
            if mode == 1 {
                put(al, "live", "e-live", b"l");
                rt.enqueue_cloud_event(ev.clone(), None)?;
            }
            if mode == 2 {
                rt.put_bucket_auto_index(&req(al, None))?;
            }
            r.list_prefixes.write().clear();
            r.list_fault.store(u8::from(mode == 3), Ordering::Relaxed);
            let err = rt.step_once(4).is_err();
            r.list_fault.store(0, Ordering::Relaxed);
            let seen = std::mem::take(&mut *r.list_buckets.write());
            let pfxs = std::mem::take(&mut *r.list_prefixes.write());
            assert_eq!(err, mode == 3, "{tag}");
            if let Some((b, only)) = want {
                let ok = (1..=2).contains(&seen.len())
                    && seen.iter().all(|x| !only || x == b)
                    && seen.iter().any(|x| x == b);
                assert!(pfxs.contains("a0/") && ok, "{tag}: {seen:?}");
            }
            assert_eq!(
                (
                    rt.queue_stats().processed_events_total,
                    job(&w, al)?.last_reconciled_ms
                ),
                (pn, Some(0)),
                "{tag}"
            );
        }
        drop((w, rt, fx));
        let fx = SingleNodeFixture::open(&img)?;
        let rt = fx.runtime(r.clone());
        let w = rt.zero_egress_worker();
        rt.set_reconcile_interval_ms(1_000);
        assert_eq!(job(&w, al)?.last_reconciled_ms, Some(0));
        let serving = || {
            rt.catalog_port()
                .get_table_by_name(&contracts::table::TableName::parse(
                    &job(&w, bt)?.target_table,
                )?)
        };
        let before = serving()?;
        rt.put_bucket_auto_index(&req(bt, Some("local-4d")))?;
        assert_eq!(serving()?, before); // oversized docs/big.txt stays
        let done = || -> Result<bool> {
            let jb = job(&w, bt)?;
            Ok(job(&w, al)?.last_reconciled_ms > Some(0)
                && jb.active_generation == 1
                && jb.last_reconciled_ms > Some(0))
        };
        for _ in 0..64 {
            if done()? {
                break;
            }
            rt.step_once(4)?;
        }
        assert!(done()?);
        let current = serving()?;
        assert_ne!(current.id, before.id);
        let b = current.vector_indexes[0].embedding.as_ref().unwrap();
        assert_eq!((b.provider_id.as_str(), b.generation), ("local-4d", 1));
        let mut exp: Vec<_> = ["d0", "d1", "d2", "d3", "extra", "stale"]
            .map(|k| (format!("docs/{k}.txt"), Some(format!("e-{k}"))))
            .into();
        let mut exp_a = exp.clone();
        exp_a.push(("docs/live.txt".into(), Some("e-live".into())));
        exp_a.sort();
        exp.sort();
        assert_eq!(
            (
                w.list_indexed_docs_page("bucket.b-alpha", 0, None, 64)?,
                w.list_indexed_docs_page("bucket.b-beta", 1, None, 64)?
            ),
            (exp_a, exp)
        );
        use contracts::auto_rag::{
            AUTO_RAG_JOB_PREFIX as J, AUTO_RAG_PUBLICATION_PREFIX as P,
            BucketAutoIndexCreationIntent as I,
        };
        let (br, mut bp) = (Arc::new(InMemBucketReader::new()), None::<AutoRagPolicy>);
        (0..5).for_each(|k| br.put("b-z-due", &format!("d{k}.md"), "e", b"late due".into()));
        br.put("b-z-10x", "d0.md", "e", b"ten x".into());
        for (n, tgt, st0, enr) in [
            (20, "b-z-due", 0, false),
            (180, "b-z-10x", 100, false),
            (0, "b-c-fail", 0, true),
        ] {
            let pth = dir.path().join(if enr { "e.img" } else { "b.img" });
            let fx = if st0 > 0 {
                SingleNodeFixture::open(&pth)?
            } else {
                SingleNodeFixture::create(&pth, 1 << 30)?
            };
            let rt = fx.runtime(br.clone()).with_enrollment(enr);
            rt.set_reconcile_interval_ms(60_000);
            let w = rt.zero_egress_worker();
            if enr {
                for (b, en) in [(tgt, true), ("b-d-idle", false)] {
                    let mut p = bp.clone().unwrap();
                    (p.policy_id, p.source_bucket, p.enabled) =
                        (format!("bucket.{b}"), b.into(), en);
                    w.upsert_policy(&p)?;
                    if en {
                        let (provider_fingerprint, target_table) =
                            (p.provider_fingerprint(), p.target_table);
                        w.put_bucket_creation_intent(
                            b,
                            &I {
                                target_table,
                                incarnation: 9,
                                provider_fingerprint,
                            },
                        )?;
                    }
                }
                let r0 = rt.discovery_stats().raw_scanned_total;
                assert!(rt.step_bucket_jobs(4).is_err());
                let s = rt.discovery_stats();
                assert!(
                    s.raw_scanned_total > r0 && s.last_turn_raw_scanned + s.last_turn_probes <= 16
                );
                assert!(rt.step_bucket_jobs(4).is_ok() && rt.step_bucket_jobs(4).is_err());
                continue;
            }
            if st0 > 0 {
                w.delete_bucket_job("b-a-0019")?;
            }
            rt.put_bucket_auto_index(&put_req(tgt, true))?;
            let mut dj = job(&w, tgt)?;
            let dp = w.get_policy(&dj.policy_id)?.unwrap();
            let dtid = fx.table_id(&dj.target_table)?;
            (dj.backfill_done, dj.last_reconciled_ms) = (true, Some(0));
            w.put_bucket_job(&dj)?;
            bp.get_or_insert_with(|| dp.clone());
            for i in st0..st0 + n {
                let (b, pid) = (format!("b-a-{i:04}"), format!("bucket.b-a-{i:04}"));
                let (mut p, mut j) = (dp.clone(), dj.clone());
                (p.policy_id, p.source_bucket, p.enabled) = (pid.clone(), b.clone(), i % 3 == 0);
                (j.bucket, j.policy_id, j.last_reconciled_ms, j.updated_at_ms) =
                    (b, pid.clone(), Some(model::time::now_ms()), 1);
                w.upsert_policy(&p)?;
                w.put_bucket_job(&j)?;
                if i < st0 + n / 2 {
                    let mut tx = fx.tr.engine().store().begin_write()?;
                    tx.put(&[P, b"policy/", pid.as_bytes(), b"/stack"].concat(), b"1")?;
                    tx.commit()?;
                }
            }
            let b0 = format!("b-a-{st0:04}");
            assert!(!w.list_bucket_jobs()?.iter().any(|j| j.bucket == b0));
            let (mut turns, mut yld) = (0, false);
            while job(&w, tgt)?.last_reconciled_ms == Some(0) {
                assert!(rt.step_bucket_jobs(2)? > 0 && turns < 400, "{tgt}");
                let s = rt.discovery_stats();
                yld |= s.last_turn_raw_scanned > 0 && s.last_turn_probes == 0;
                assert!(
                    s.last_turn_raw_scanned + s.last_turn_probes <= 16
                        && s.peak_reconcile_states <= 16
                );
                if turns % 2 == 0 {
                    let mut lv = ev.clone();
                    lv.id = format!("lv-{st0}-{turns}");
                    rt.enqueue_cloud_event(lv, None)?;
                    rt.step_once(1)?;
                }
                turns += 1;
            }
            let st = rt.discovery_stats();
            assert!(
                yld && query_doc_chunks(fx.tr.engine(), dtid, tgt, "d0.md")? > 0
                    && rt.drain_pending()? < 400
                    && (st0 != 0 || st.peak_reconcile_states >= 1)
            );
        }
        // C4h: independent lane rearm, bounded revisit, error/prune recovery, and restart.
        {
            use super::super::reconcile::{DEFAULT_DISCOVERY_BUDGET as B, DiscoveryLaneKind};
            let bnd = 2 * (4usize.div_ceil((B - 1) / 4) + 1);
            let now = model::time::now_ms();
            let pth = dir.path().join("c4h.img");
            let [b0, b1, b2, b3] = ["b-j-busy", "b-j-due", "b-j-delay", "b-z-prune"];
            let fx = SingleNodeFixture::create(&pth, 1 << 30)?;
            let rt = fx.runtime(br.clone());
            let w = rt.zero_egress_worker();
            let set = |w: &AutoRagWorker, b, d, l| -> Result<()> {
                let mut j = job(w, b)?;
                (j.owned, j.backfill_done, j.last_reconciled_ms) = (false, d, Some(l));
                w.put_bucket_job(&j)
            };
            for b in [b0, b1, b2, b3] {
                let n = if b == b0 { 24 } else { 2 };
                (0..n).for_each(|k| br.put(b, &format!("d{k}.md"), "e", b"ok".into()));
                rt.put_bucket_auto_index(&put_req(b, true))?;
                set(&w, b, b != b0, now)?;
            }
            let rt = rt.with_enrollment(true);
            rt.set_reconcile_interval_ms(50);
            let p = w.get_policy("bucket.b-j-due")?.unwrap();
            let it = I {
                provider_fingerprint: p.provider_fingerprint(),
                target_table: p.target_table,
                incarnation: 3,
            };
            let adv = |b, l| job(&w, b).is_ok_and(|j| j.last_reconciled_ms > Some(l));
            assert!(rt.step_bucket_jobs(1)? > 0 && !job(&w, b0)?.backfill_done);
            w.put_bucket_creation_intent(b1, &it)?;
            assert!((0..bnd).any(|_| rt.step_bucket_jobs(1).is_err()));
            assert!(!job(&w, b0)?.backfill_done);
            set(&w, b0, true, now + 60_000)?;
            set(&w, b3, true, now + 60_000)?;
            assert!((0..bnd).any(|_| rt.step_bucket_jobs(1).is_err()));
            set(&w, b1, true, 0)?;
            set(&w, b2, true, now.saturating_sub(60))?;
            assert!((0..bnd).any(|_| {
                let _ = rt.step_bucket_jobs(4);
                adv(b1, 0) && adv(b2, now)
            }));
            assert!(w.get_bucket_creation_intent(b1)?.is_some());
            set(&w, b3, true, 0)?;
            assert!((0..bnd).any(|_| {
                let _ = rt.step_bucket_jobs(1);
                rt.repair_scheduler.lock().reconciles.contains_key(b3)
            }));
            let (pk, st) = ([J, b3.as_bytes()].concat(), fx.tr.engine().store());
            let saved = st.snapshot()?.get(&pk)?.unwrap();
            let raw = |v: &[u8]| -> Result<()> {
                let mut tx = st.begin_write()?;
                tx.put(&pk, v)?;
                tx.commit().map(|_| ())
            };
            // Start Jobs at the wrapped three-row page while prune reads b3.
            // On the next turn Creations leaves Jobs enough budget to reach b3.
            rt.repair_scheduler.lock().next_lane = DiscoveryLaneKind::Jobs;
            raw(b"corrupt")?;
            let r0 = rt.discovery_stats().raw_scanned_total;
            assert!((0..2).all(|_| matches!(rt.step_bucket_jobs(1), Err(Error::Corruption(_)))));
            assert!(rt.discovery_stats().raw_scanned_total > r0);
            raw(&saved)?;
            drop((w, rt, fx));
            let fx = SingleNodeFixture::open(&pth)?;
            let rt = fx.runtime(br).with_enrollment(true);
            rt.set_reconcile_interval_ms(60_000);
            let w = rt.zero_egress_worker();
            assert!((0..bnd).any(|_| rt.step_bucket_jobs(4).is_err()));
            w.delete_bucket_creation_intent(b1)?;
            set(&w, b0, false, now)?;
            assert!((0..80).any(|_| matches!(rt.step_bucket_jobs(32), Ok(0))));
            let dtid = fx.table_id(&job(&w, b1)?.target_table)?;
            assert!(rt.discovery_stats().peak_reconcile_states <= 16 && job(&w, b0)?.backfill_done);
            assert_eq!(query_doc_chunks(fx.tr.engine(), dtid, b1, "d0.md")?, 1);
        }
        // C4i: failed background reconcile stays due with backoff, survives restart/rebind/delete, recovers cleanly.
        {
            let (fr, pth) = (
                Arc::new(InMemBucketReader::new()),
                dir.path().join("c4i.img"),
            );
            let [bf, bg] = ["b-i-fail", "b-i-good"];
            fr.put(bf, "a-bad.md", "e1", b"bad".into());
            fr.put(bf, "z-ok.md", "e2", b"ok".into());
            fr.put(bg, "ok.md", "e3", b"ok".into());
            fr.set_read_fault(bf, "a-bad.md", ReadFault::Backend("perm"));
            let fx = SingleNodeFixture::create(&pth, 1 << 30)?;
            let rt = fx.runtime(fr.clone());
            let w = rt.zero_egress_worker();
            rt.set_reconcile_interval_ms(1_000);
            for b in [bf, bg] {
                rt.put_bucket_auto_index(&put_req(b, true))?;
                let mut j = job(&w, b)?;
                (j.backfill_done, j.last_reconciled_ms) = (true, Some(0));
                w.put_bucket_job(&j)?;
            }
            for _ in 0..10 {
                if rt.step_bucket_jobs(1)? == 0 {
                    break;
                }
            }
            let wait = |ms| {
                #[allow(clippy::disallowed_methods)]
                std::thread::sleep(std::time::Duration::from_millis(ms));
            };
            let dlq_len = |rt: &AutoRagRuntime| -> Result<usize> {
                Ok(rt
                    .list_dlq(Some("bucket.b-i-fail"), 10, None)?
                    .entries
                    .len())
            };
            let quiet = |rt: &AutoRagRuntime| -> Result<()> {
                assert!((0..4).any(|_| matches!(rt.step_bucket_jobs(1), Ok(0))));
                Ok(())
            };
            let bftid = fx.table_id(&job(&w, bf)?.target_table)?;
            assert!(job(&w, bg)?.last_reconciled_ms > Some(0));
            assert_eq!(job(&w, bf)?.last_reconciled_ms, Some(0));
            assert_eq!(query_doc_chunks(fx.tr.engine(), bftid, bf, "z-ok.md")?, 1);
            assert_eq!(dlq_len(&rt)?, 1);
            quiet(&rt)?;
            assert_eq!(dlq_len(&rt)?, 1);
            wait(80);
            while rt.step_bucket_jobs(1)? > 0 {}
            assert_eq!(job(&w, bf)?.last_reconciled_ms, Some(0));
            assert_eq!(dlq_len(&rt)?, 2);
            wait(80);
            quiet(&rt)?;
            assert_eq!(dlq_len(&rt)?, 2); // 2nd backoff doubled (124ms > 80ms)
            drop((w, rt, fx));
            let fx = SingleNodeFixture::open(&pth)?;
            let rt = fx.runtime(fr.clone());
            let w = rt.zero_egress_worker();
            rt.set_reconcile_interval_ms(1_000);
            while rt.step_bucket_jobs(1)? > 0 {}
            assert_eq!(job(&w, bf)?.last_reconciled_ms, Some(0));
            assert_eq!(dlq_len(&rt)?, 3);
            fr.clear_read_fault(bf, "a-bad.md");
            rt.delete_bucket_auto_index(bg)?;
            wait(80);
            while rt.step_bucket_jobs(1)? > 0 {}
            let ts = job(&w, bf)?.last_reconciled_ms;
            assert!(ts > Some(0));
            let tid = fx.table_id(&job(&w, bf)?.target_table)?;
            assert_eq!(query_doc_chunks(fx.tr.engine(), tid, bf, "a-bad.md")?, 1);
            assert_eq!(query_doc_chunks(fx.tr.engine(), tid, bf, "z-ok.md")?, 1);
            rt.put_bucket_auto_index(&put_req(bf, true))?;
            assert_eq!(job(&w, bf)?.last_reconciled_ms, ts);
            // C4j: bounded retiring-generation cleanup, deferral, fairness, restart, and residual check.
            use super::super::generation::AutoRagBranchReader as BrT;
            use contracts::auto_rag::{self as ar, GenerationRetirement as GR};
            use contracts::branch::{BranchId, BranchRef};
            struct Br(std::sync::atomic::AtomicU8);
            impl BrT for Br {
                fn list_branches(&self) -> Result<Vec<BranchRef>> {
                    match self.0.load(Ordering::Relaxed) {
                        2 => Err(Error::backend_message("unavail")),
                        1 => Ok(vec![serde_json::from_str(r#"{"branch_id":"p","scope":{"kind":"table","target":"bucket_b_ret"},"base_generation":1,"base_timestamp_ms":10,"created_at_ms":10,"overlay_key_count":0,"status":"active"}"#).unwrap()]),
                        _ => Ok(vec![]),
                    }
                }
                fn pinned_table(&self, _: &BranchId, _: &str) -> Result<TableId> {
                    Ok(TableId(9004))
                }
            }
            let k = |p: &[u8], s: &[u8]| [p, s].concat();
            let cnt = |s: &volume::Store, p: &[u8]| {
                let sn = s.snapshot().unwrap();
                sn.scan_prefix(p, None, 128).unwrap().entries.len()
            };
            let (st, eng) = (fx.tr.engine().store(), fx.tr.engine());
            let bn = Arc::new(Br(1.into()));
            let brd: Arc<dyn BrT> = bn.clone();
            rt.attach_branch_reader(Arc::downgrade(&brd));
            rt.set_reconcile_interval_ms(60_000);
            fr.put("b-ret", "docs/live.txt", "e-l", b"l".into());
            fr.put("b-ret-z", "due.txt", "e-d", b"d".into());
            rt.put_bucket_auto_index(&put_req("b-ret", true))?;
            rt.put_bucket_auto_index(&put_req("b-ret-z", true))?;
            let (mut ja, mut jz) = (job(&w, "b-ret")?, job(&w, "b-ret-z")?);
            (ja.activated_at, ja.backfill_done) = (100, true);
            ja.last_reconciled_ms = Some(u64::MAX / 2);
            (jz.backfill_done, jz.last_reconciled_ms) = (true, Some(0));
            let base = (*eng.get_table_schema(ja.active_table_id)?).clone();
            for g in 1..=4u64 {
                let (mut sc, tid, act) = (base.clone(), 9000 + g, (g == 4).then_some(5u64));
                sc.id = TableId(tid);
                let v = serde_json::json!({"n":g,"provider_fingerprint":"fp"});
                eng.create_hidden_generation_table(&sc, &serde_json::from_value(v).unwrap())?;
                ja.retiring_generations.push(serde_json::from_value(serde_json::json!({"generation":g,"table_id":tid,"activated_at":act,"state":"Pending","owned":true,"swapped_at_ms":0,"drain_until_ms":0})).unwrap());
            }
            w.put_bucket_job(&ja)?;
            w.put_bucket_job(&jz)?;
            let g3i = k(ar::AUTO_RAG_IDX_PREFIX, b"bucket.b-ret/g3/");
            let (g3s, g3y) = (k(&g3i, b"sub/"), 3u64.to_be_bytes());
            let pk = |p: &[u8], s: &[u8]| k(p, &k(b"bucket.b-ret/", s));
            let pfxs: &[(&[u8], &[u8], usize, usize)] = &[
                (ar::AUTO_RAG_IDX_PREFIX, b"g2/", 32, 0),
                (ar::AUTO_RAG_IDX_PREFIX, b"g3/d", 40, 0),
                (ar::AUTO_RAG_IDX_PREFIX, b"g3/sub/", 40, 40),
                (ar::AUTO_RAG_IDX_PREFIX, b"g3/z", 10, 0),
                (ar::AUTO_RAG_DOC_PREFIX, b"g3/", 5, 0),
                (ar::AUTO_RAG_DIRTY_PREFIX, &g3y, 5, 0),
                (ar::AUTO_RAG_IDX_PREFIX, b"g30/", 1, 1),
                (ar::AUTO_RAG_IDX_PREFIX, b"g0/", 1, 2),
            ];
            let mut tx = st.begin_write()?;
            for (p, s, n, _) in pfxs {
                let pre = pk(p, s);
                (0..*n).try_for_each(|i| tx.put(&k(&pre, format!("{i:02}").as_bytes()), b"m"))?;
            }
            tx.commit()?;
            let mut lv = ev.clone();
            lv.subject = "b-ret/docs/live.txt".into();
            lv.data = serde_json::json!({"bucket":"b-ret","key":"docs/live.txt","etag":"e-l"});
            rt.enqueue_cloud_event(lv, None)?;
            let rs = |w: &AutoRagWorker| job(w, "b-ret").map(|j| j.retiring_generations);
            let (mut due, mut unav, mut i) = (false, 0u8, 0);
            while i < 12 && !(due && unav >= 2) {
                i += 1;
                rt.step_bucket_jobs(4)?;
                let g = rs(&w)?;
                let rem = cnt(st, &g3i) - cnt(st, &g3s);
                if g[2].state == GR::Retiring && (1..50).contains(&rem) {
                    due |= job(&w, "b-ret-z")?.last_reconciled_ms > Some(0);
                    (unav == 0).then(|| rt.step_once(1)).transpose()?;
                    bn.0.store(2, Ordering::Relaxed);
                    unav += 1;
                    let has = |id| eng.get_table_schema(TableId(id)).is_ok();
                    assert!(!has(9003) && has(9004) && g[3].state == GR::Pending);
                }
            }
            assert!(due && unav >= 2 && rt.queue_stats().processed_events_total == 1);
            let mut tx = st.begin_write()?;
            tx.put(&k(&g3i, b"d00-late"), b"x")?;
            tx.commit()?;
            drop((w, rt, fx, brd, bn));
            let fx = SingleNodeFixture::open(&pth)?;
            let (rt, st, eng) = (fx.runtime(fr), fx.tr.engine().store(), fx.tr.engine());
            let (w, ok): (_, Arc<dyn BrT>) = (rt.zero_egress_worker(), Arc::new(Br(0.into())));
            rt.attach_branch_reader(Arc::downgrade(&ok));
            assert_eq!(rs(&w)?[2].state, GR::Retiring);
            while rt.step_bucket_jobs(4)? > 0 {}
            assert!(rs(&w)?.iter().all(|g| g.state == GR::Dropped));
            assert!((9001..=9004).all(|id| eng.get_table_schema(TableId(id)).is_err()));
            assert!(pfxs.iter().all(|(p, s, _, n)| cnt(st, &pk(p, s)) == *n));
            // C4v: Scan::into_entries lease drop (break/error/exhaust) and cleanup cursor boundaries.
            let (g5, g5s) = (
                pk(ar::AUTO_RAG_IDX_PREFIX, b"g5/"),
                pk(ar::AUTO_RAG_IDX_PREFIX, b"g5/sub/"),
            );
            let mut tx = st.begin_write()?;
            let big = vec![b'v'; volume::tree::MAX_VALUE_BYTES];
            for i in 0..4u8 {
                tx.put(&k(&g5, format!("r{i}").as_bytes()), &big)?;
            }
            tx.put(&k(&g5, b"r4"), b"s")?;
            for i in 0..34u8 {
                tx.put(&k(&g5s, format!("{i:02}").as_bytes()), b"f")?;
            }
            tx.commit()?;
            drop(st.snapshot()?.scan_prefix(&g5, None, 4)?);
            let base_used = st.memory_telemetry().budget.used_bytes;
            let mut it = st.snapshot()?.scan_prefix(&g5, None, 4)?.into_entries();
            assert!(it.next().is_some() && st.memory_telemetry().budget.used_bytes > base_used);
            drop(it);
            assert_eq!(st.memory_telemetry().budget.used_bytes, base_used);
            let err: Result<()> = (|| {
                let mut it = st.snapshot()?.scan_prefix(&g5, None, 4)?.into_entries();
                assert!(it.next().is_some());
                Err(Error::backend_message("abort"))
            })();
            assert!(err.is_err() && st.memory_telemetry().budget.used_bytes == base_used);
            let mut it = st.snapshot()?.scan_prefix(&g5, None, 4)?.into_entries();
            while it.next().is_some() {}
            assert!(it.next().is_none() && st.memory_telemetry().budget.used_bytes > base_used);
            drop(it);
            assert_eq!(st.memory_telemetry().budget.used_bytes, base_used);
            let mut ja5 = job(&w, "b-ret")?;
            ja5.retiring_generations.push(serde_json::from_value(serde_json::json!({"generation":5,"table_id":9005,"activated_at":null,"state":"Retiring","owned":true,"swapped_at_ms":0,"drain_until_ms":0})).unwrap());
            w.put_bucket_job(&ja5)?;
            let c_at = |key: Vec<u8>| Some([&[0, 0, 1][..], &key].concat());
            let mut cur = None;
            assert_eq!(
                w.step_generation_manifest_cleanup(&ja5, 5, TableId(9005), &mut cur)?,
                (false, 3)
            );
            assert_eq!(cur, c_at(k(&g5, b"r2")));
            assert!(st.snapshot()?.get(&k(&g5, b"r3"))?.is_some());
            let mut bad = ja5.clone();
            bad.target_table = "wrong".into();
            assert!(
                w.step_generation_manifest_cleanup(&bad, 5, TableId(9005), &mut cur)
                    .is_err()
            );
            assert_eq!(cur, c_at(k(&g5, b"r2")));
            assert_eq!(
                w.step_generation_manifest_cleanup(&ja5, 5, TableId(9005), &mut cur)?,
                (false, 2)
            );
            assert_eq!(cur, c_at(k(&g5s, b"29")));
            while !w
                .step_generation_manifest_cleanup(&ja5, 5, TableId(9005), &mut cur)?
                .0
            {}
            assert!(cur.is_none() && cnt(st, &g5) == 34 && cnt(st, &g5s) == 34);
            fx.run_gc()?;
        }
        Ok(())
    }

    #[test]
    fn c4k_bounded_policy_selection_and_replay() -> Result<()> {
        use contracts::{auto_rag as ar, events::CloudEvent};
        let (dir, r) = (tempfile::tempdir()?, Arc::new(InMemBucketReader::new()));
        let fx = SingleNodeFixture::create(&dir.path().join("c4k.img"), 1 << 30)?;
        let (st, rt) = (fx.tr.engine().store(), fx.runtime(r.clone()));
        let w = rt.zero_egress_worker();
        let q = || rt.queue_stats().processed_events_total;
        let up = |p: &AutoRagPolicy| rt.upsert_policy(p, super::super::UpsertPrecondition::Any);
        let idx = |p: &str, k: &str| w.get_index_record(p, "docs", k).unwrap().is_some();
        let is_c = |e: Option<Error>| matches!(e, Some(Error::Corruption(_)));
        let ev = |i: &str, k: &str| -> CloudEvent {
            serde_json::from_str(&format!(r#"{{"specversion":"1.0","id":"{i}","source":"g","type":"io.gamja.storage.object.put","time_ms":1,"subject":"docs/{k}","severity":"info","data":{{"bucket":"docs","key":"{k}","etag":"e-{i}"}}}}"#)).unwrap()
        };
        let mk = |id: &str, t: &str, inc: &[&str], cap: u64| {
            let mut p: AutoRagPolicy = serde_json::from_value(serde_json::json!({"policy_id":id,"source_bucket":"docs","target_table":t,"chunk_tokens":512,"chunk_overlap":64,"sparse_bm25":false,"provider_id":"local-4d","provider_dims":4,"include_prefixes":inc,"max_object_bytes":cap,"enabled":true,"created_at_ms":1,"updated_at_ms":1})).unwrap();
            p.binding = Some(ar::PolicyBinding::new(ar::PolicyOwner::Operator).unwrap());
            p
        };
        let (pp, sp) = (ar::AUTO_RAG_POLICY_PREFIX, ar::AUTO_RAG_PUBLICATION_PREFIX);
        for i in 0..20 {
            let id = format!("bucket.s-{i:02}");
            let raw = ar::codec::encode_policy(&mk(&id, "t_s", &["all/"], 64))?;
            st.put_kv(&[pp, id.as_bytes()].concat(), &raw)?;
            st.put_kv(&[sp, b"policy/", id.as_bytes(), b"/stack"].concat(), b"1")?;
        }
        let (la, al): (&[&str], &[&str]) = (&["late/", "all/"], &["all/"]);
        for i in 0..40 {
            let (id, inc) = (format!("p-{i:03}"), if i % 39 == 0 { la } else { al });
            let p = mk(&id, &format!("t_{i:03}"), inc, if i == 0 { 8 } else { 64 });
            rt.ensure_table(TableId(500 + i), &p, "local")?;
            up(&p)?;
        }
        r.put("docs", "late/a.txt", "e-1", vec![b'a'; 32]);
        r.put("docs", "late/c.txt", "e-2", vec![b'c'; 32]);
        r.put("docs", "all/b.txt", "e-3", b"four".into());
        r.put("docs", "all/d.txt", "e-4", b"outb".into());
        rt.enqueue_cloud_event(ev("1", "late/a.txt"), None)?;
        let t = (0..16)
            .take_while(|_| q() == 0 && rt.step_once(1).unwrap() >= 1)
            .count();
        let rc = || r.read_calls.swap(0, Ordering::Relaxed);
        assert!((3..16).contains(&t) && q() == 1 && rt.queue_stats().queue_len == 0 && rc() == 1);
        assert!(r.max_read_bytes.load(Ordering::Relaxed) == 64 && idx("p-039", "late/a.txt"));
        assert!(rt.list_dlq(Some("p-000"), 10, None)?.entries.len() == 1);
        assert!(rt.enqueue_cloud_event(ev("2", "late/c.txt"), None)? && rt.step_once(1)? >= 1);
        up(&mk("p-040", "t_001", &["late/"], 64))?;
        rt.delete_policy("p-039")?;
        assert!(rt.drain_pending()? >= 1 && q() == 2 && rc() == 1 && !idx("p-040", "late/c.txt"));
        up(&mk("p-039", "t_039", la, 64))?;
        let pk20 = [pp, b"p-020"].concat();
        let saved20 = st.snapshot()?.get(&pk20)?.unwrap();
        st.put_kv(&pk20, b"corrupt")?;
        assert!(is_c(rt.process_outbox_event(ev("3", "all/b.txt")).err()));
        assert!(rt.enqueue_cloud_event(ev("4", "all/b.txt"), None)?);
        assert!((0..8).any(|_| is_c(rt.step_once(1).err())) && q() == 2);
        st.put_kv(&pk20, &saved20)?;
        assert!(rt.drain_pending()? >= 1 && rt.process_outbox_event(ev("5", "all/d.txt")).is_ok());
        let ok = |k: &str| (0..40).all(|i| idx(&format!("p-{i:03}"), k));
        assert!(q() == 4 && ok("all/b.txt") && ok("all/d.txt"));
        // Scan failure discards tentative page matches; handler failure keeps the suffix.
        let sample = || (0..40).map(|i| rt.stats(&format!("p-{i:03}")).unwrap());
        let att = || sample().map(|s| s.indexed_objects).collect::<Vec<_>>();
        // No bucket jobs or recovery work may contribute to this event's turns.
        assert_eq!(rt.step_once(1)?, 0);
        let b1: Vec<_> = sample().collect();
        assert_eq!(rc(), 2);
        let failures = rt.queue_stats().failed_events_total;
        st.put_kv(&pk20, b"corrupt")?;
        assert!(rt.enqueue_cloud_event(ev("6", "all/b.txt"), Some(b"four".into()))?);
        // Twenty shadowed rows consume the first page and four slots of the second.
        for (turn, end) in [0, 12, 12, 12, 28, 40].into_iter().enumerate() {
            if turn == 4 {
                st.put_kv(&pk20, &saved20)?;
            }
            let work = rt.step_once(1);
            if matches!(turn, 2 | 3) {
                assert!(
                    matches!(work, Err(Error::Corruption(_))),
                    "turn {turn}: {work:?}"
                );
            } else {
                assert_eq!(work?, 1, "turn {turn} including background work");
            }
            let state = rt.queue_stats();
            let done = u64::from(end == 40);
            assert_eq!(state.processed_events_total, 4 + done, "turn {turn}");
            assert_eq!(state.queue_len, usize::from(end != 40), "turn {turn}");
            assert_eq!(rc(), 0, "turn {turn} payload reads");
            for (i, (before, stats)) in b1.iter().zip(sample()).enumerate() {
                let id = &stats.policy_id;
                let published = w.get_index_record(id, "docs", "all/b.txt")?;
                let published = published.and_then(|record| record.source_etag);
                let expected = if i < end { "e-6" } else { "e-4" };
                assert_eq!(
                    (
                        stats.indexed_objects - before.indexed_objects,
                        stats.failed_events - before.failed_events
                    ),
                    (u64::from(i < end), 0),
                    "turn {turn} prefix {end} {id} dispatch (indexed, failed), last error {:?}",
                    stats.last_error
                );
                assert_eq!(
                    published.as_deref(),
                    Some(expected),
                    "turn {turn} {id} publication"
                );
            }
            assert_eq!(
                state.failed_events_total - failures,
                [0, 0, 1, 2, 2, 2][turn],
                "turn {turn}"
            );
        }
        let b2 = att();
        let sk20 = [ar::AUTO_RAG_STATS_PREFIX, b"p-020"].concat();
        let snap = st.snapshot()?;
        let mut bad = vec![(sk20.clone(), snap.get(&sk20)?.unwrap()[..].to_vec())];
        bad.extend(
            snap.scan_prefix(&[ar::AUTO_RAG_IDX_PREFIX, b"p-020/g0/"].concat(), None, 4)?
                .entries
                .clone(),
        );
        drop(snap);
        assert!(bad.len() > 1);
        for (k, _) in &bad {
            st.put_kv(k, b"corrupt")?;
        }
        assert!(rt.enqueue_cloud_event(ev("7", "all/b.txt"), Some(b"four".into()))?);
        assert!(rt.step_once(1)? >= 1 && rt.step_once(1)? >= 1 && is_c(rt.step_once(1).err()));
        assert!((0..40).all(|i| {
            let s = rt.stats(&format!("p-{i:03}"));
            if i == 20 {
                is_c(s.err())
            } else {
                s.unwrap().indexed_objects == b2[i] + u64::from(i < 20)
            }
        }));
        for (k, v) in &bad {
            st.put_kv(k, v)?;
        }
        for end in [28, 40] {
            assert_eq!(rt.step_once(1)?, 1);
            assert_eq!(q(), 5 + u64::from(end == 40));
            for (i, (n, base)) in att().into_iter().zip(&b2).enumerate() {
                assert_eq!(
                    n - base,
                    u64::from(i < end),
                    "handler prefix {end} p-{i:03}"
                );
            }
            assert_eq!(rc(), 0);
        }
        // C4n: snapshot replacement recomputes the uncommitted suffix and its read.
        let lim = |lo: usize, hi: usize, cap: u64| -> Result<()> {
            (lo..hi).try_for_each(|i| {
                let mut p = rt.get_policy(&format!("p-{i:03}"))?.unwrap();
                p.max_object_bytes = cap;
                up(&p).map(|_| ())
            })
        };
        let dlq = |p: usize| {
            rt.list_dlq(Some(&format!("p-{p:03}")), 32, None)
                .unwrap()
                .entries
                .len()
        };
        let dlq_all = || (0..40).map(dlq).collect::<Vec<_>>();
        let rb = |v| r.max_read_bytes.swap(v, Ordering::Relaxed);
        let far = || std::time::Instant::now() + std::time::Duration::from_secs(3600);
        let check = |bi: &[u64], bd: &[usize], f: &dyn Fn(usize) -> Option<bool>| {
            (0..40).all(|i| match f(i) {
                Some(ok) => att()[i] - bi[i] == u64::from(ok) && dlq(i) - bd[i] == usize::from(!ok),
                None => att()[i] == bi[i] && dlq(i) == bd[i],
            })
        };
        // (id, key, pre_cap, suf_cap, pre20, post20, fault)
        let cases: &[(&str, &str, u64, u64, u64, u64, bool)] = &[
            ("8", "all/h.txt", 8, 8, 8, 64, false),
            ("9", "all/l.txt", 64, 8, 64, 8, false),
            ("10", "all/e.txt", 64, 64, 64, 64, true),
            ("11", "all/u.txt", 64, 64, 64, 64, false),
        ];
        for (idx, &(id, key, pre, suf, pre20, post20, fault)) in cases.iter().enumerate() {
            lim(0, 16, pre)?;
            lim(16, 40, suf)?;
            lim(20, 21, pre20)?;
            r.put("docs", key, &format!("e-{id}"), vec![b'x'; 32]);
            if fault {
                r.set_read_fault("docs", key, ReadFault::Backend("boom"));
            }
            let (bi, bd, pre_ok) = (att(), dlq_all(), pre == 64 && !fault);
            let _ = (rb(0), rc());
            assert!(rt.enqueue_cloud_event(ev(id, key), None)?);
            assert!((0..4).all(|_| rt.step_once(1).unwrap() >= 1) && rc() == 1 && rb(0) == pre);
            assert!(check(&bi, &bd, &|i| (i < 16).then_some(pre_ok)));
            st.put_kv(&pk20, b"corrupt")?;
            assert!(st.expire_stale_snapshot_pins_at(far(), 95) >= 1);
            assert!(rt.step_once(1).is_err() && is_c(rt.step_once(1).err()));
            r.clear_read_fault("docs", key);
            st.put_kv(&pk20, &saved20)?;
            if pre20 != post20 {
                lim(20, 21, post20)?;
            }
            let want_lim = suf.max(post20);
            assert!(rt.drain_pending()? >= 1 && q() == 7 + idx as u64);
            assert_eq!((id, rc(), rb(0)), (id, 1, want_lim));
            assert!(check(&bi, &bd, &|i| {
                Some(if i < 16 {
                    pre_ok
                } else {
                    (if i == 20 { post20 } else { suf }) == 64
                })
            }));
        }
        // Retry of failure recording keeps the bound read error without re-reading.
        lim(0, 40, 64)?;
        r.put("docs", "all/f.txt", "e-12", vec![b'z'; 32]);
        r.set_read_fault("docs", "all/f.txt", ReadFault::Backend("boom"));
        let (bf_i, bf_d) = (att(), dlq_all());
        let saved_sk20 = st.snapshot()?.get(&sk20)?.unwrap()[..].to_vec();
        st.put_kv(&sk20, b"corrupt")?;
        let _ = rc();
        assert!(rt.enqueue_cloud_event(ev("12", "all/f.txt"), None)?);
        assert!((0..5).any(|_| is_c(rt.step_once(1).err())) && rc() == 1);
        assert!((0..40).all(|i| dlq(i) - bf_d[i] == usize::from(i < 20)));
        st.put_kv(&sk20, &saved_sk20)?;
        assert!(rt.drain_pending()? >= 1 && q() == 11 && rc() == 0);
        assert!(check(&bf_i, &bf_d, &|_| Some(false)));
        r.clear_read_fault("docs", "all/f.txt");
        Ok(())
    }

    #[test]
    fn c4r_backfill_page_selection_contract() -> Result<()> {
        use contracts::slab::acquisition::row;
        let (dir, r) = (tempfile::tempdir()?, Arc::new(InMemBucketReader::new()));
        let emb = Arc::new(AtomicUsize::new(0));
        let fx = SingleNodeFixture::create(&dir.path().join("c4r.img"), 1 << 30)?;
        let (st, rt) = (fx.tr.engine().store(), fx.runtime(r.clone()));
        rt.set_backfill_concurrency(2);
        rt.calls.store(Some(Arc::clone(&emb)));
        let (pid, bk) = ("bucket.docs", "docs");
        let ik = |k: &str| {
            let h = blake3::hash(format!("{bk}\0{k}").as_bytes()).to_hex();
            [b"\x82rag_idx/bucket.docs/g0/".as_slice(), h.as_bytes()].concat()
        };
        let sl = "w0000 ".repeat(1800);
        let slen = sl.len() as u64;
        r.put(bk, "a.txt", "e1", b"in".into());
        r.put(bk, "b.txt", "e2", sl.into_bytes());
        r.put(bk, "c.txt", "e3", b"sm".into());
        let mut req = put_req(bk, true);
        req.sparse_bm25 = Some(false);
        rt.put_bucket_auto_index(&req)?;
        let w = rt.zero_egress_worker();
        let mut p1 = w.get_policy(pid)?.unwrap();
        let p0 = p1.clone();
        (p1.chunk_tokens, p1.chunk_overlap) = (16, 0);
        w.replace_policy(&p1, Some(&p0))?;
        assert!(rt.step_bucket_jobs(16)? > 0);
        assert_eq!(st.snapshot()?.get(&ik("a.txt"))?.unwrap()[0], 0x00);
        assert_eq!(st.snapshot()?.get(&ik("b.txt"))?.unwrap()[0], row::TAG);
        let (mut saw, mut gens, mut saved) = (Vec::new(), Vec::new(), None);
        let (dups, empty) = (["a.txt", "b.txt", "a.txt"], [&""[..0]; 0]);
        w.visit_index_records_for_generation(pid, 0, bk, empty, |k| k, |_, _| Ok(()))?;
        assert!(st.min_active_reader_gen().is_none());
        let mut vis = |k, rec: Option<contracts::auto_rag::DocChunkIndexRecord>| {
            gens.push(st.min_active_reader_gen());
            if saw.is_empty() {
                saved = st.snapshot()?.get(&ik("b.txt"))?.map(|b| b.to_vec());
                st.put_kv(&ik("b.txt"), b"corrupt")?;
            }
            saw.push((k, rec.and_then(|x| x.source_etag)));
            Ok(())
        };
        w.visit_index_records_for_generation(pid, 0, bk, dups, |k| k, &mut vis)?;
        let want = [("a.txt", "e1"), ("b.txt", "e2"), ("a.txt", "e1")];
        let want: Vec<_> = want.into_iter().map(|(k, e)| (k, Some(e.into()))).collect();
        assert!(st.min_active_reader_gen().is_none() && gens[0].is_some());
        assert!(gens.iter().all(|g| *g == gens[0]) && saw == want);
        let rerun = || {
            let mut j = w.get_bucket_job(bk)?.unwrap();
            (j.backfill_done, j.backfill_cursor_after_key) = (false, None);
            w.put_bucket_job(&j)
        };
        let rc = || r.read_calls.swap(0, Ordering::Relaxed);
        let _ = rc();
        rerun()?;
        assert!(matches!(rt.step_bucket_jobs(16), Err(Error::Corruption(_))) && rc() == 0);
        st.put_kv(&ik("b.txt"), saved.as_deref().unwrap())?;
        let etag =
            |x: Option<contracts::auto_rag::DocChunkIndexRecord>| x.and_then(|r| r.source_etag);
        let got = w.get_index_records_for_generation(pid, 0, bk, &dups)?;
        assert!(
            got.into_iter()
                .map(etag)
                .eq(want.into_iter().map(|(_, e)| e))
        );
        let e0 = emb.load(Ordering::Relaxed);
        rerun()?;
        let n = rt.step_bucket_jobs(16)?;
        assert_eq!((n, rc(), emb.load(Ordering::Relaxed)), (3, 0, e0));
        r.put(bk, "c.txt", "e3", vec![b'z'; slen as usize + 1024]);
        r.put(bk, "d.txt", "e4", b"new".into());
        let mut p2 = p1.clone();
        p2.max_object_bytes = slen + 512;
        w.replace_policy(&p2, Some(&p1))?;
        rerun()?;
        assert!(rt.step_bucket_jobs(16)? == 3 && rc() == 1);
        let g = |k| w.get_index_record_for_generation(pid, 0, bk, k);
        assert!(g("c.txt")?.is_none() && g("d.txt")?.is_some());
        r.put(bk, "z.txt", "ez", b"late".into());
        r.set_read_fault(bk, "z.txt", ReadFault::Backend("boom"));
        let sp = contracts::embedding::EmbeddingProviderSpec::deterministic("local-8d", 8, 9);
        rt.install_provider("local", sp)?;
        req.provider_id = Some("local-8d".into());
        rt.put_bucket_auto_index(&req)?;
        let _ = rt.step_bucket_jobs(16)?;
        let j = w.get_bucket_job(bk)?.unwrap();
        let pd = j.pending_generation.unwrap();
        assert_eq!((j.active_generation, pd.failed), (0, 1));
        assert!(pd.cursor_after_key.is_none());
        let (schema, cdc) = (
            fx.tr.engine().get_table_schema(j.active_table_id)?,
            model::cdc::FastCdcParams::default(),
        );
        let (mut alt_schema, mut alt_ver, mut alt_policy) =
            ((*schema).clone(), (*schema).clone(), p2.clone());
        (alt_schema.incarnation, alt_ver.schema_version) =
            (schema.incarnation + 1, schema.schema_version + 1);
        alt_policy.chunk_tokens += 1;
        let alt_cdc = model::cdc::FastCdcParams::new(64, 128, 256);
        let fp = contracts::auto_rag::DerivationFingerprint::new;
        let base_rec = g("a.txt")?.unwrap();
        let rec = |k: &str, d| contracts::auto_rag::DocChunkIndexRecord {
            object_key: k.into(),
            derivation: d,
            ..base_rec.clone()
        };
        let (f0, f1, f2, f3) = (
            fp(&p2, &schema, 0, Some(cdc)),
            fp(&p2, &schema, 1, Some(cdc)),
            fp(&p2, &schema, 2, Some(cdc)),
            fp(&p2, &schema, 3, Some(cdc)),
        );
        let (fs, fv, fpol, fc) = (
            fp(&p2, &alt_schema, 3, Some(cdc)),
            fp(&p2, &alt_ver, 3, Some(cdc)),
            fp(&alt_policy, &schema, 3, Some(cdc)),
            fp(&p2, &schema, 3, Some(alt_cdc)),
        );
        let mut skip = w.backfill_can_skip(&p2, j.active_table_id)?;
        let over = p2.max_object_bytes + 1;
        for (ct, key, rk, et, sz, d, want) in [
            (Some("text/markdown"), "x.rs", "x.rs", "e1", 2, f0, true),
            (Some("application/json"), "x.md", "x.md", "e1", 2, f1, true),
            (Some("application/json"), "x.md", "x.md", "e1", 2, f0, false),
            (Some("text/x-rust"), "x.json", "x.json", "e1", 2, f2, true),
            (Some("text/plain"), "x.md", "x.md", "e1", 2, f0, true),
            (None, "x.txt", "x.txt", "e1", 2, f3, true),
            (None, "x.txt", "x.txt", "e1", 2, fs, false),
            (None, "x.txt", "x.txt", "e1", 2, fv, false),
            (None, "x.txt", "x.txt", "e1", 2, fpol, false),
            (None, "x.txt", "x.txt", "e1", 2, fc, false),
            (None, "x.txt", "miss.txt", "e1", 2, f3, false),
            (None, "x.txt", "x.txt", "bad", 2, f3, false),
            (None, "x.txt", "x.txt", "e1", over, f3, false),
        ] {
            assert_eq!(skip(&rec(rk, d), ct, key, et, sz), want, "{ct:?}/{key}");
        }
        let w_cdc = w.clone().with_fastcdc_params(alt_cdc);
        let mut skip_cdc = w_cdc.backfill_can_skip(&p2, j.active_table_id)?;
        assert!(skip_cdc(&rec("x.txt", fc), None, "x.txt", "e1", 2));
        assert!(!skip_cdc(&rec("x.txt", f3), None, "x.txt", "e1", 2));
        drop((skip, skip_cdc, w_cdc));
        // C4w: inline/4095/4096/multi-slab bytes, standalone+worker, delete, recovery.
        use contracts::auto_rag::{self as ar, codec::encode_chunk_index as enc};
        let (sl, tid) = (fx.tr.engine().slab_port(), j.active_table_id);
        let chk = |p: &str, k: &str, extents, rec: &ar::DocChunkIndexRecord| -> Result<()> {
            let h = blake3::hash(format!("{bk}\0{k}").as_bytes()).to_hex();
            let key = [ar::AUTO_RAG_IDX_PREFIX, p.as_bytes(), b"/g0/", h.as_bytes()].concat();
            let raw = st.snapshot()?.get(&key)?.unwrap();
            if extents > 0 {
                assert_eq!(row::references(&raw)?.len() > 1, extents > 1);
            }
            let b = (extents != 0)
                .then(|| table::engine::codec::decode_raw_or_slab(sl.as_ref(), &raw))
                .transpose()?;
            assert_eq!(
                (raw[0], b.as_deref().unwrap_or(&raw[1..])),
                (if extents == 0 { 0 } else { row::TAG }, &*enc(rec)?)
            );
            Ok(())
        };
        chk(pid, "a.txt", 0x00, &base_rec)?;
        chk(pid, "b.txt", 1, &g("b.txt")?.unwrap())?;
        let mut p3 = p2.clone();
        (p3.policy_id, p3.target_table, p3.max_object_bytes) =
            ("s.c4w".into(), "t_c4w".into(), 1 << 20);
        p3.binding = Some(ar::PolicyBinding::new(ar::PolicyOwner::Operator)?);
        rt.ensure_table(TableId(909), &p3, "local")?;
        w.upsert_policy(&p3)?;
        {
            use table::auto_rag::{AutoRagIndexer as Ix, IndexObjectRequest as Rq};
            let emb3 = rt.resolve_embedder(rt.provider("local", "local-4d")?, Some(&p3), None)?;
            let ix = Ix::new(fx.tr.engine(), Some(emb3.as_ref()), cdc);
            let put = |k: &str, et: &str, b: &[u8]| {
                ix.index_object(Rq {
                    policy: &p3,
                    bucket: bk,
                    object_key: k,
                    etag: Some(et),
                    content_type: Some("text/plain"),
                    payload: b,
                    exact_source_chunks: None,
                    prev_record: None,
                    now_ms: 1,
                })
            };
            let th = "t0000 ".repeat(960).into_bytes();
            let (prb, thr) = (
                enc(&put("th0.txt", "e", &th)?.record)?.len(),
                table::engine::codec::SLAB_SPILL_THRESHOLD_BYTES,
            );
            for (k, n, extents) in [("th1.txt", thr - 1, 0), ("th2.txt", thr, 1)] {
                let rec = put(k, &"e".repeat(1 + n - prb), &th)?.record;
                assert_eq!(enc(&rec)?.len(), n);
                chk("s.c4w", k, extents, &rec)?;
            }
            let (mk, mb) = ("m".repeat(1000), "m ".repeat(4_200).into_bytes());
            let mr = put(&mk, "em", &mb)?.record;
            assert!(enc(&mr)?.len() > 256 * 1024);
            chk("s.c4w", &mk, 2, &mr)?;
        }
        let oid = *blake3::hash(object_partition_key(bk, "a.txt").as_bytes()).as_bytes();
        let rk = table::keys::meta_key(tid, &[b"rag/revision/".as_slice(), &oid].concat())?;
        let rev = st
            .snapshot()?
            .get(&rk)?
            .map_or([0; 32], |v| v[1..].try_into().unwrap());
        let pr = *blake3::hash(&st.snapshot()?.get(&ik("a.txt"))?.unwrap()).as_bytes();
        let (t0, t1, t2, z9) = (
            tid.0.to_be_bytes(),
            0u64.to_be_bytes(),
            1u64.to_be_bytes(),
            [9; 32],
        );
        let mut ib = b"\x00\x0bbucket.docs\x00\x04docs\x00\x05a.txt".to_vec();
        ib.extend([t1, t0, t1, t1, t2].concat());
        ib.extend([rev, z9, pr, [1; 32], [2; 32]].concat());
        ib.push(0);
        ib.extend(blake3::hash(&enc(&base_rec)?).as_bytes());
        let (pfx, sf) = (
            ar::AUTO_RAG_PUBLICATION_PREFIX,
            model::binary::seal_blake3_frame,
        );
        st.put_kv(&[pfx, b"pending/", &t0, &oid].concat(), &sf(pfx, &ib))?;
        st.put_kv(&[pfx, b"policy/", pid.as_bytes(), b"/", &z9].concat(), &z9)?;
        let e1 = emb.load(Ordering::Relaxed);
        drop((w, rt, fx));
        let fx = SingleNodeFixture::open(&dir.path().join("c4r.img"))?;
        let rt = fx.runtime(r);
        rt.calls.store(Some(Arc::clone(&emb)));
        let w = rt.zero_egress_worker();
        let has_a = || w.get_index_record(pid, bk, "a.txt").unwrap().is_some();
        assert!(w.has_pending_publications(tid)? && w.recover_publications(16)? == 1);
        assert!(!w.has_pending_publications(tid)? && emb.load(Ordering::Relaxed) == e1 && has_a());
        let del = serde_json::from_str(r#"{"event_id":"d","kind":"delete","bucket":"docs","object_key":"a.txt","timestamp_ms":2}"#).unwrap();
        let cp = w.get_policy(pid)?.unwrap();
        assert!(w.process_event_for_policy(&cp, &del)?.is_some() && !has_a());
        assert_eq!(emb.load(Ordering::Relaxed), e1);
        Ok(())
    }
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
    req.sparse_bm25 = Some(false);

    // Phase 1: create store, enable toggle, backfill partway, then simulate crash/restart.
    let target_table_name;
    {
        let fx = SingleNodeFixture::create(&img, 16 << 30)?;
        let rt = fx.runtime(reader.clone());
        rt.calls.store(Some(Arc::clone(&embed_calls)));
        rt.set_backfill_concurrency(4);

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
    let rt = fx.runtime(reader.clone());
    rt.calls.store(Some(Arc::clone(&embed_calls)));
    rt.set_backfill_concurrency(4);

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

    assert_eq!(embed_calls.load(Ordering::Relaxed), total);

    let tid = fx.table_id(&target_table_name)?;
    for index in [0, interrupted - 1, interrupted, total - 1] {
        let key = format!("doc-{index:05}.txt");
        assert_eq!(query_doc_chunks(&engine, tid, "docs", &key)?, 1);
    }
    let schema = engine.get_table_schema(tid)?;
    let binding = schema.vector_indexes[0].embedding.as_ref().unwrap();
    assert_eq!(
        binding.provider_etag,
        rt.provider("local", "local-4d")?.row_etag
    );
    Ok(())
}
