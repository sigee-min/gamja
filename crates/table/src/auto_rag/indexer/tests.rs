use super::*;
use crate::{
    auto_rag::{AutoRagWorker, DeterministicV1, store::idx_key},
    engine::TableEngine,
    test_support::{K4TableCluster, ReplicatedTableKvBridge, slab_live_extent_count, temp_engine},
};
use contracts::{
    auto_rag::{
        AUTO_RAG_IDX_PREFIX, AUTO_RAG_PUBLICATION_PREFIX, AutoRagEventKind, AutoRagObjectEvent,
        CreateAutoRagPolicyReq,
    },
    table::{
        AbortTransactReq, AttributeValue, BatchGetReq, BatchGetResp, BatchWriteOp, BatchWriteReq,
        BatchWriteResp, BatchWriteTableOps, CommitTransactReq, DeleteItemReq, DeleteItemResp,
        GetItemReq, GetItemResp, Item, KeyScalar, MAX_BATCH_WRITE_ITEMS, MAX_TRANSACT_WRITE_ITEMS,
        PartitionDirectoryPort, PrepareTransactReq, PrepareTransactResp, PutItemReq, PutItemResp,
        QueryReq, QueryResp, ReturnValues, TableId, TableKey, TableMetricsSnapshot,
        TransactWriteReq, TransactWriteResp, UpdateItemReq, UpdateItemResp,
        validate_item_with_limit,
    },
    test_support::MemTable,
};
use model::{Result, cdc::FastCdcParams};
use parking_lot::Mutex;
use std::{collections::BTreeMap, sync::Arc};

const DENSE_DIM: usize = 1536;

fn seeded(dims: usize, seed: u64) -> DeterministicV1 {
    DeterministicV1::from_spec(contracts::embedding::EmbeddingProviderSpec::deterministic(
        "offline", dims, seed,
    ))
    .unwrap()
}

fn make_policy(
    policy_id: &str,
    target_table: &str,
    dense_dim: Option<usize>,
    chunk_tokens: usize,
    chunk_overlap: usize,
) -> Result<AutoRagPolicy> {
    let mut p = CreateAutoRagPolicyReq {
        policy_id: policy_id.into(),
        source_bucket: "docs".into(),
        prefix_filter: "guides/".into(),
        target_table: target_table.into(),
        vector_index_name: dense_dim.map(|_| "rag_vec".into()),
        sparse_index_name: Some("rag_bm25".into()),
        chunk_tokens,
        chunk_overlap,
        sparse_bm25: true,
        provider_id: dense_dim.map(|_| "offline".into()),
        max_object_bytes: 1024 * 1024,
        enabled: true,
    }
    .into_policy(1_700_000_000_000)?;
    p.provider_dims = dense_dim;
    p.binding = Some(contracts::auto_rag::PolicyBinding::new(
        contracts::auto_rag::PolicyOwner::Operator,
    )?);
    Ok(p)
}

fn test_policy() -> Result<AutoRagPolicy> {
    make_policy("idx-req-policy", "rag_idx_req_tbl", None, 64, 8)
}

fn recovery_policy(dense_dim: Option<usize>) -> Result<AutoRagPolicy> {
    make_policy("recovery-policy", "rag_recovery_tbl", dense_dim, 24, 4)
}

fn exact_chunks(count: usize) -> Vec<Vec<u8>> {
    (0..count)
        .map(|i| format!("Distinct document chunk {i}.").into_bytes())
        .collect()
}

fn exact_chunk_request<'a>(
    policy: &'a AutoRagPolicy,
    chunks: &'a [Vec<u8>],
) -> IndexObjectRequest<'a> {
    IndexObjectRequest {
        policy,
        bucket: "docs",
        object_key: "guides/chunks.txt",
        etag: Some("etag-1"),
        content_type: Some("text/plain"),
        payload: &[],
        exact_source_chunks: Some(chunks),
        prev_record: None,
        now_ms: 1_700_000_001_000,
    }
}

fn publication_event(chunks: usize) -> AutoRagObjectEvent {
    AutoRagObjectEvent {
        event_id: "ownership".into(),
        kind: AutoRagEventKind::Put,
        bucket: "docs".into(),
        object_key: "guides/ownership.txt".into(),
        etag: Some("owned".into()),
        content_type: Some("text/plain".into()),
        timestamp_ms: 123,
        payload: None,
        source_chunks: Some(exact_chunks(chunks)),
    }
}

fn stale_row_from(template: &Item, stale_sk: &str, stale_idx: usize) -> Item {
    let mut row = template.clone();
    row.insert("sk".into(), AttributeValue::S(stale_sk.to_owned()));
    row.insert(
        "chunk_index".into(),
        AttributeValue::N(stale_idx.to_string()),
    );
    row
}

fn recovery_payload() -> Vec<u8> {
    (0..12)
        .map(|i| {
            format!(
                "## Section {i}\nParagraph {i} contains distinct recovery words alpha_{i} beta_{i} gamma_{i}.\n\n"
            )
        })
        .collect::<String>()
        .into_bytes()
}

#[derive(Default)]
struct PayloadAllocations {
    queried: Vec<[(usize, usize); 2]>,
    written: Vec<[(usize, usize); 2]>,
}

fn payload_allocations(item: &Item) -> [(usize, usize); 2] {
    let (AttributeValue::S(body), AttributeValue::V(emb)) = (&item["body"], &item["emb"]) else {
        panic!("expected a dense chunk row");
    };
    [
        (body.as_ptr().addr(), body.capacity()),
        (emb.as_ptr().addr(), emb.capacity() * size_of::<f32>()),
    ]
}

/// Simulate an interruption in a private batch before the revision CAS.
struct PartialAckTarget {
    owner: TableEngine,
    admit: bool,
    lose_reply: bool,
    _dir: tempfile::TempDir,
    revisions: Mutex<BTreeMap<[u8; 32], TargetRevision>>,
    table: MemTable,
    partial_on_batch: Mutex<Option<usize>>,
    before_batch: Option<Box<dyn Fn() + Send + Sync>>,
    batch_sizes: Mutex<Vec<usize>>,
    payload_allocations: Option<Mutex<PayloadAllocations>>,
}

impl PartialAckTarget {
    fn new(policy: &AutoRagPolicy, partial_on_batch: Option<usize>) -> Result<Self> {
        let schema = default_rag_table_schema(TableId(910), policy)?;
        Self::with_schema(&schema, partial_on_batch)
    }

    fn with_schema(schema: &TableSchema, partial_on_batch: Option<usize>) -> Result<Self> {
        let table = MemTable::new();
        table.create_table(schema)?;
        let (dir, _, owner) = temp_engine("metadata.img")?;
        Ok(Self {
            owner,
            _dir: dir,
            admit: true,
            lose_reply: false,
            revisions: Mutex::default(),
            table,
            partial_on_batch: Mutex::new(partial_on_batch),
            before_batch: None,
            batch_sizes: Mutex::new(Vec::new()),
            payload_allocations: None,
        })
    }

    fn schema(&self, policy: &AutoRagPolicy) -> Result<TableSchema> {
        self.get_table_schema_by_name(&TableName::parse(&policy.target_table)?)
    }

    fn rows(&self, schema: &TableSchema, pk: &str) -> Result<Vec<Item>> {
        batch::query_object_items(self, schema, pk)
    }

    fn put_row(&self, table_id: TableId, item: Item) -> Result<()> {
        self.table.put_item(&PutItemReq {
            table_id,
            item,
            condition: None,
            return_values: ReturnValues::None,
        })?;
        Ok(())
    }

    fn del_row(&self, table_id: TableId, pk: &str, sk: &str) -> Result<()> {
        self.table.delete_item(&DeleteItemReq {
            table_id,
            key: TableKey {
                pk: KeyScalar::String(pk.to_owned()),
                sk: Some(KeyScalar::String(sk.to_owned())),
            },
            condition: None,
            return_values: ReturnValues::None,
        })?;
        Ok(())
    }

    fn chunk_count(&self, req: &IndexObjectRequest<'_>) -> Result<usize> {
        let schema = self.schema(req.policy)?;
        let pk = object_partition_key(req.bucket, req.object_key);
        Ok(self.rows(&schema, &pk)?.len())
    }
}

impl AutoRagTableTarget for PartialAckTarget {
    fn publication_owner(&self) -> Result<&TableEngine> {
        if !self.admit {
            return Err(Error::FeatureNotActive);
        }
        Ok(&self.owner)
    }
    fn target_revision(&self, _: TableId, object: &[u8; 32]) -> Result<TargetRevision> {
        Ok(self
            .revisions
            .lock()
            .get(object)
            .copied()
            .unwrap_or_default())
    }
    fn settle_publication(&self, _: TableId, _: TargetRevision) -> Result<()> {
        Ok(())
    }
    fn publish_object(&self, change: TargetChange<'_>) -> Result<()> {
        let mut revisions = self.revisions.lock();
        if revisions.get(&change.object).copied().unwrap_or_default() != change.expected {
            return Err(Error::conflict("stale writer"));
        }
        let mut requests = Vec::new();
        let mut ops = change.ops.into_iter();
        while ops.len() > 0 {
            let batch: Vec<_> = ops.by_ref().take(MAX_BATCH_WRITE_ITEMS).collect();
            if let Some(allocations) = &self.payload_allocations {
                allocations
                    .lock()
                    .written
                    .extend(batch.iter().filter_map(|op| match op {
                        BatchWriteOp::Put(item) => Some(payload_allocations(item)),
                        BatchWriteOp::Delete(_) => None,
                    }));
            }
            if let Some(check) = &self.before_batch {
                check();
            }
            let mut sizes = self.batch_sizes.lock();
            sizes.push(batch.len());
            if *self.partial_on_batch.lock() == Some(sizes.len()) {
                return Err(Error::backend_message(format!(
                    "1 unprocessed operations in batch {} ({} requested)",
                    requests.len() + 1,
                    batch.len()
                )));
            }
            requests.push(BatchWriteReq {
                tables: vec![BatchWriteTableOps {
                    table_id: change.table,
                    ops: batch,
                }],
            });
        }
        for req in requests {
            assert!(self.table.batch_write(&req)?.unprocessed.is_empty());
        }
        revisions.insert(change.object, change.next);
        if self.lose_reply {
            return Err(Error::OutcomeUnknown("lost target acknowledgement".into()));
        }
        Ok(())
    }
    fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        self.table.get_table_schema_by_name(name)
    }
    fn get_table_schema_by_id(&self, table_id: TableId) -> Result<TableSchema> {
        self.table.get_table_schema(table_id)
    }
}

impl TablePort for PartialAckTarget {
    fn put_item(&self, _: &PutItemReq) -> Result<PutItemResp> {
        panic!("unexpected put_item")
    }
    fn get_item(&self, _: &GetItemReq) -> Result<GetItemResp> {
        panic!("unexpected get_item")
    }
    fn update_item(&self, _: &UpdateItemReq) -> Result<UpdateItemResp> {
        panic!("unexpected update_item")
    }
    fn delete_item(&self, _: &DeleteItemReq) -> Result<DeleteItemResp> {
        panic!("unexpected delete_item")
    }
    fn query(&self, req: &QueryReq) -> Result<QueryResp> {
        let response = self.table.query(req)?;
        if let Some(allocations) = &self.payload_allocations {
            allocations
                .lock()
                .queried
                .extend(response.items.iter().map(payload_allocations));
        }
        Ok(response)
    }
    fn batch_get(&self, _: &BatchGetReq) -> Result<BatchGetResp> {
        panic!("unexpected batch_get")
    }
    fn batch_write(&self, _: &BatchWriteReq) -> Result<BatchWriteResp> {
        panic!("unguarded write")
    }
    fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
        self.table.transact_write(req)
    }
    fn prepare_transact_item(&self, _: &PrepareTransactReq) -> Result<PrepareTransactResp> {
        panic!("unexpected prepare_transact_item")
    }
    fn commit_transact(&self, _: &CommitTransactReq) -> Result<()> {
        panic!("unexpected commit_transact")
    }
    fn abort_transact(&self, _: &AbortTransactReq) -> Result<()> {
        panic!("unexpected abort_transact")
    }
    fn table_metrics(&self, _: TableId) -> Result<TableMetricsSnapshot> {
        panic!("unexpected table_metrics")
    }
}

fn fresh_oracle_rows(
    policy: &AutoRagPolicy,
    dense_dim: Option<usize>,
    fastcdc: FastCdcParams,
    req: IndexObjectRequest<'_>,
) -> Result<(IndexedObjectOutcome, Vec<Item>)> {
    let target = PartialAckTarget::new(policy, None)?;
    let schema = target.schema(policy)?;
    let pk = object_partition_key(req.bucket, req.object_key);
    let fresh_req = IndexObjectRequest {
        prev_record: None,
        ..req
    };
    let embedder = dense_dim.map(DeterministicV1::new);
    let outcome = AutoRagIndexer::new(
        &target,
        embedder.as_ref().map(|e| e as &dyn Embedder),
        fastcdc,
    )
    .index_object(fresh_req)?;
    Ok((outcome, target.rows(&schema, &pk)?))
}

#[test]
fn source_identity_keys_preserve_golden_digests() {
    for (object_key, digest) in [
        (
            "guides/intro.md",
            "614b39a7f0e3c671ff4ae491888cca0474b1b9bcdf60f534df51a62cb0ddf1f9",
        ),
        (
            "guides/한글📚.md",
            "6b36edebf8835c4327527b97bfcc720b1add2ffcd5e2045ba60b5b6852527c8c",
        ),
    ] {
        assert_eq!(
            idx_key("policy", "docs", object_key),
            [AUTO_RAG_IDX_PREFIX, b"policy/g0/", digest.as_bytes()].concat()
        );
        assert_eq!(
            object_partition_key("docs", object_key),
            format!("rag#docs#{object_key}")
        );
    }

    let below_limit = MAX_PARTITION_KEY_BYTES - "rag#docs#".len() - 1;
    let unicode_key = format!(
        "{}{}",
        "é".repeat(below_limit / 2),
        "a".repeat(below_limit % 2)
    );
    for (mut key, digest) in [
        (
            "a".repeat(below_limit),
            "c0583ce788188032852848788758a409603c852b772fb0a879d2297849442464",
        ),
        (
            unicode_key,
            "904f1ad2d05463ee614d4ed71a57998c65008de3c206c8e5edd126fb3f32a054",
        ),
    ] {
        for expected_len in [MAX_PARTITION_KEY_BYTES - 1, MAX_PARTITION_KEY_BYTES] {
            let candidate = format!("rag#docs#{key}");
            assert_eq!(candidate.len(), expected_len);
            assert_eq!(object_partition_key("docs", &key), candidate);
            key.push('x');
        }
        assert_eq!(format!("rag#docs#{key}").len(), MAX_PARTITION_KEY_BYTES + 1);
        assert_eq!(
            object_partition_key("docs", &key),
            format!("rag#docs#h#{digest}")
        );
        assert_eq!(
            idx_key("policy", "docs", &key),
            [AUTO_RAG_IDX_PREFIX, b"policy/g0/", digest.as_bytes()].concat()
        );
    }
}

#[test]
fn dense_reorder_reuses_the_queried_payload_allocations_across_batches() -> Result<()> {
    let mut policy = test_policy()?;
    policy.chunk_tokens = 1024;
    policy.provider_id = Some("offline".into());
    policy.provider_dims = Some(DENSE_DIM);
    let count = 8 * MAX_BATCH_WRITE_ITEMS + 1;
    let mut chunks: Vec<_> = (0..count)
        .map(|idx| {
            format!(
                "Distinct document chunk {idx:03}. {}",
                "payload ".repeat(120)
            )
            .into_bytes()
        })
        .collect();
    let mut target = PartialAckTarget::new(&policy, None)?;
    let initial_req = exact_chunk_request(&policy, &chunks);
    let first = AutoRagIndexer::new(
        &target,
        Some(&DeterministicV1::new(DENSE_DIM)),
        FastCdcParams::default(),
    )
    .index_object(initial_req)?;
    assert_eq!(first.indexed_chunks, count as u64);
    let schema = target.schema(&policy)?;
    let pk = object_partition_key(initial_req.bucket, initial_req.object_key);
    let mut expected_rows = target.rows(&schema, &pk)?;
    expected_rows.rotate_left(1);
    for (idx, item) in expected_rows.iter_mut().enumerate() {
        item.insert("sk".into(), AttributeValue::S(chunk_sort_key(idx)));
        item.insert("chunk_index".into(), AttributeValue::N(idx.to_string()));
    }

    chunks.rotate_left(1);
    target.batch_sizes.get_mut().clear();
    target.payload_allocations = Some(Mutex::new(PayloadAllocations::default()));
    let second = AutoRagIndexer::new(&target, None, FastCdcParams::default()).index_object(
        IndexObjectRequest {
            prev_record: Some(&first.record),
            etag: Some("etag-2"),
            now_ms: first.record.updated_at_ms + 1,
            ..exact_chunk_request(&policy, &chunks)
        },
    )?;
    assert_eq!(
        (second.indexed_chunks, second.skipped_unchanged_chunks),
        (count as u64, count as u64)
    );
    assert_eq!(
        *target.batch_sizes.lock(),
        [vec![MAX_BATCH_WRITE_ITEMS; 8], vec![1]].concat()
    );

    let observed = target.payload_allocations.take().unwrap().into_inner();
    let mut expected = observed.queried;
    assert_eq!(expected.len(), count);
    expected.rotate_left(1);
    assert_eq!(observed.written, expected);
    assert_eq!(target.rows(&schema, &pk)?, expected_rows);

    let mut expected_record = first.record;
    expected_record.source_chunk_hashes.rotate_left(1);
    expected_record.source_etag = Some("etag-2".into());
    expected_record.updated_at_ms += 1;
    assert_eq!(second.record, expected_record);
    Ok(())
}

#[test]
fn partial_ack_rejected_on_put_shrink_and_delete() -> Result<()> {
    let policy = test_policy()?;
    let cdc = FastCdcParams::new(2048, 4096, 8192);
    let max = MAX_BATCH_WRITE_ITEMS;

    // 1. Put partial ack (singleton + second of three batches).
    for (count, failed_batch) in [(1, 1), (2 * max + 1, 2)] {
        let chunks = exact_chunks(count);
        let req = exact_chunk_request(&policy, &chunks);
        let target = PartialAckTarget::new(&policy, Some(failed_batch))?;
        let indexer = AutoRagIndexer::new(&target, None, cdc);

        let err = indexer
            .index_object(req)
            .expect_err("partial ack must fail");
        let requested = count.min(max);
        assert!(
            err.to_string().contains(&format!(
                "1 unprocessed operations in batch {failed_batch} ({requested} requested)"
            )),
            "{err}"
        );
        assert_eq!(*target.batch_sizes.lock(), vec![requested; failed_batch]);
        assert_eq!(target.chunk_count(&req)?, 0);

        let recovered = indexer.index_object(req)?;
        assert_eq!(
            (
                recovered.indexed_chunks,
                recovered.skipped_unchanged_chunks,
                recovered.record.chunk_item_keys.len()
            ),
            (count as u64, 0, count)
        );
        assert_eq!(target.chunk_count(&req)?, count);
    }

    // 2. Shrink partial ack leaves stale slot until retry succeeds.
    {
        let chunks = exact_chunks(3);
        let req = exact_chunk_request(&policy, &chunks);
        let target = PartialAckTarget::new(&policy, Some(2))?;
        let indexer = AutoRagIndexer::new(&target, None, cdc);
        let first = indexer.index_object(req)?;
        let shrink = IndexObjectRequest {
            exact_source_chunks: Some(&chunks[..1]),
            prev_record: Some(&first.record),
            ..req
        };
        assert!(
            indexer
                .index_object(shrink)
                .unwrap_err()
                .to_string()
                .contains("1 unprocessed operations")
        );
        assert_eq!(target.chunk_count(&req)?, 3);

        let recovered = indexer.index_object(shrink)?;
        assert_eq!(
            (recovered.indexed_chunks, &recovered.record.chunk_item_keys),
            (0, &first.record.chunk_item_keys[..1].to_vec())
        );
        let schema = target.schema(&policy)?;
        let items = target.rows(&schema, &object_partition_key(req.bucket, req.object_key))?;
        assert_eq!(items.len(), 1);
        assert_eq!(
            items[0].get("sk"),
            Some(&AttributeValue::S(chunk_sort_key(0)))
        );
        assert_eq!(*target.batch_sizes.lock(), vec![3, 2, 2]);
    }

    // 3. Delete partial ack above transaction limit.
    {
        let count = MAX_TRANSACT_WRITE_ITEMS + 1;
        let chunks = exact_chunks(count);
        let req = exact_chunk_request(&policy, &chunks);
        let index_batches = count.div_ceil(max);
        let target = PartialAckTarget::new(&policy, Some(index_batches + 2))?;
        let indexer = AutoRagIndexer::new(&target, None, cdc);
        assert_eq!(indexer.index_object(req)?.indexed_chunks, count as u64);

        assert!(
            indexer
                .delete_object_chunks(&policy, req.bucket, req.object_key, None)
                .unwrap_err()
                .to_string()
                .contains("1 unprocessed operations")
        );
        assert_eq!(
            (target.batch_sizes.lock().len(), target.chunk_count(&req)?),
            (index_batches + 2, count)
        );
        assert_eq!(
            indexer.delete_object_chunks(&policy, req.bucket, req.object_key, None)?,
            count as u64
        );
        assert_eq!(target.chunk_count(&req)?, 0);
        assert_eq!(
            indexer.delete_object_chunks(&policy, req.bucket, req.object_key, None)?,
            0
        );
        assert_eq!(target.batch_sizes.lock().len(), index_batches * 2 + 2);
    }
    Ok(())
}

#[test]
fn partial_ack_model_rollback_repairs_unchanged_and_edited_rows() -> Result<()> {
    for (generation, edit) in [(0, false), (7, true)] {
        let (_dir, _, engine) = temp_engine("rollback.img")?;
        let a = recovery_policy(Some(3))?;
        let mut b = a.clone();
        b.provider_id = Some("replacement".into());
        b.binding = Some(a.binding.as_ref().unwrap().next_revision()?);
        let mut event = AutoRagObjectEvent {
            event_id: "rollback".into(),
            kind: AutoRagEventKind::Put,
            bucket: a.source_bucket.clone(),
            object_key: "guides/rollback.md".into(),
            etag: Some("unchanged".into()),
            content_type: Some("text/markdown".into()),
            timestamp_ms: 123,
            payload: Some(recovery_payload().repeat(MAX_BATCH_WRITE_ITEMS)),
            source_chunks: None,
        };
        let mut target = PartialAckTarget::new(&a, None)?;
        let schema = target.schema(&a)?;
        let tid = schema.id;
        let pk = object_partition_key(&event.bucket, &event.object_key);
        let observer = AutoRagWorker::zero_egress(engine.clone());
        let read = {
            let (id, bucket, key) = (
                a.policy_id.clone(),
                event.bucket.clone(),
                event.object_key.clone(),
            );
            move || observer.get_index_record_for_generation(&id, generation, &bucket, &key)
        };
        let check = read.clone();
        target.before_batch = Some(Box::new(move || {
            if let Some(record) = check().unwrap() {
                assert!(
                    record.committed,
                    "old version remains visible during staging"
                );
            }
        }));
        let target = Arc::new(target);
        let worker = |seed| {
            AutoRagWorker::new(engine.clone(), Arc::new(seeded(3, seed)))
                .with_table_target(target.clone())
        };
        let original = worker(1);
        original.upsert_policy(&a)?;
        assert!(
            original
                .process_event_for_generation(&a, &event, Some(tid), generation, false)?
                .succeeded
        );
        let prior = read()?.unwrap();
        let can_skip = original.backfill_can_skip(&a, tid)?;
        let skip = |rec| {
            can_skip(
                rec,
                Some("text/markdown"),
                "guides/rollback.md",
                "unchanged",
                100,
            )
        };
        assert!(skip(&prior));

        target.batch_sizes.lock().clear();
        *target.partial_on_batch.lock() = Some(2);
        let replacement = worker(2);
        replacement.replace_policy(&b, Some(&a))?;
        if generation == 0 {
            assert!(
                !replacement
                    .process_event_for_policy(&b, &event)?
                    .unwrap()
                    .succeeded
            );
        } else {
            let stage = replacement.stage_backfill_chunk_for_generation(
                &b,
                vec![(event.clone(), None)],
                tid,
                generation,
                false,
            )?;
            assert_eq!(stage.failed, 1);
            assert_eq!(
                replacement.commit_backfill_meta_for_generation(&b, vec![stage], generation)?,
                0
            );
        }

        let expected_emb = |row: &Item| {
            let AttributeValue::S(text) = &row["body"] else {
                panic!("missing text")
            };
            AttributeValue::V(seeded(3, 1).embed(&[text]).unwrap().remove(0))
        };
        assert!(
            target
                .rows(&schema, &pk)?
                .iter()
                .all(|row| row["emb"] == expected_emb(row))
        );
        let interrupted = read()?.unwrap();
        assert_eq!(interrupted, prior);
        assert!(skip(&interrupted));
        assert_eq!(
            original.list_indexed_docs_page(&a.policy_id, generation, None, 1)?[0].1,
            event.etag
        );

        if edit {
            event
                .payload
                .as_mut()
                .unwrap()
                .extend_from_slice(b"New tail.");
            event.etag = Some("edited".into());
        }
        let stale_req = IndexObjectRequest {
            policy: &a,
            bucket: &event.bucket,
            object_key: &event.object_key,
            etag: event.etag.as_deref(),
            content_type: event.content_type.as_deref(),
            payload: event.payload.as_deref().unwrap(),
            exact_source_chunks: None,
            prev_record: Some(&prior),
            now_ms: 456,
        };
        let (repairs, _) = AutoRagIndexer::new(
            target.as_ref(),
            Some(&seeded(3, 1)),
            FastCdcParams::default(),
        )
        .plan_object_write_ops(stale_req, &schema)?;
        if !edit {
            assert!(repairs.is_empty());
        }
        for op in repairs {
            if let BatchWriteOp::Put(row) = op {
                assert_eq!(row["emb"], expected_emb(&row));
            }
        }

        let recovered = worker(1);
        let mut a_recovered = a.clone();
        a_recovered.binding = Some(b.binding.as_ref().unwrap().next_revision()?);
        recovered.replace_policy(&a_recovered, Some(&b))?;
        let stage = recovered.stage_backfill_chunk_for_generation(
            &a_recovered,
            vec![(event, Some(interrupted))],
            tid,
            generation,
            false,
        )?;
        assert_eq!(read()?.unwrap(), prior);
        assert_eq!(
            recovered.commit_backfill_meta_for_generation(&a_recovered, vec![stage], generation)?,
            1
        );
        let repaired = read()?.unwrap();
        assert!(repaired.committed && repaired.derivation == prior.derivation);
        let rows = target.rows(&schema, &pk)?;
        assert_eq!(rows.len(), repaired.chunk_item_keys.len());
        assert!(rows.iter().all(|row| row["emb"] == expected_emb(row)));
    }
    Ok(())
}

#[test]
fn metadata_preflight_enforces_limits_and_preserves_generation_state() -> Result<()> {
    use contracts::validation::MAX_OBJECT_KEY_BYTES;

    // 1. Preflight rejects invalid metadata before issuing any chunk batches.
    let policy = test_policy()?;
    let target = Arc::new(PartialAckTarget::new(&policy, None)?);
    let indexer = AutoRagIndexer::new(target.as_ref(), None, FastCdcParams::new(2048, 4096, 8192));
    let chunks = exact_chunks(MAX_BATCH_WRITE_ITEMS + 1);
    let suffix = "/aurora-λ.txt";
    let ok_key = format!(
        "{}{suffix}",
        "k".repeat(MAX_OBJECT_KEY_BYTES - suffix.len())
    );
    let over_key = format!("{ok_key}x");
    let mut req = exact_chunk_request(&policy, &chunks);
    req.object_key = &over_key;
    assert!(indexer.index_object(req).is_err());
    assert!(target.batch_sizes.lock().is_empty() && target.chunk_count(&req)? == 0);

    req.object_key = &ok_key;
    let outcome = indexer.index_object(req)?;
    assert_eq!(
        (target.chunk_count(&req)?, target.batch_sizes.lock().clone()),
        (chunks.len(), vec![MAX_BATCH_WRITE_ITEMS, 1])
    );
    let oversized_etag = "x".repeat(1025);
    req.etag = Some(&oversized_etag);
    req.prev_record = Some(&outcome.record);
    assert!(indexer.index_object(req).is_err());
    assert_eq!(
        (target.chunk_count(&req)?, target.batch_sizes.lock().clone()),
        (chunks.len(), vec![MAX_BATCH_WRITE_ITEMS, 1])
    );

    // 3. Generation & backfill replacements preserve prior record when preflight rejects.
    let (_dir, _, engine) = temp_engine("preflight.img")?;
    let worker_target = Arc::new(PartialAckTarget::new(&policy, None)?);
    let tid = worker_target.schema(&policy)?.id;
    let worker = AutoRagWorker::zero_egress(engine).with_table_target(worker_target.clone());
    worker.upsert_policy(&policy)?;
    let mut event = AutoRagObjectEvent {
        event_id: "nebula-147".into(),
        object_key: "guides/nebula-147.txt".into(),
        etag: Some("e".repeat(1024)),
        source_chunks: Some(exact_chunks(3)),
        ..publication_event(0)
    };
    let generation = 7;
    let read = || {
        worker.get_index_record_for_generation(
            &policy.policy_id,
            generation,
            &event.bucket,
            &event.object_key,
        )
    };
    assert!(
        worker
            .process_event_for_generation(&policy, &event, Some(tid), generation, false)?
            .succeeded
    );
    let previous = read()?.unwrap();

    event.source_chunks = Some(vec![b"replacement text".to_vec()]);
    event.etag.as_mut().unwrap().push('x');
    event.validate()?;
    let rejected =
        worker.process_event_for_generation(&policy, &event, Some(tid), generation, false)?;
    assert!(!rejected.succeeded && rejected.error.unwrap().contains("source_etag"));
    let ordinary = worker.process_event_for_policy(&policy, &event)?.unwrap();
    assert!(!ordinary.succeeded && ordinary.error.unwrap().contains("source_etag"));
    let stage = |ev| {
        worker.stage_backfill_chunk_for_generation(
            &policy,
            vec![(ev, Some(previous.clone()))],
            tid,
            generation,
            false,
        )
    };
    let mut large = event.clone();
    large.source_chunks = Some(exact_chunks(MAX_BATCH_WRITE_ITEMS + 1));
    let (oversized_batch, invalid) = (stage(large)?, stage(event.clone())?);
    assert_eq!((oversized_batch.failed, invalid.failed), (1, 1));
    assert_eq!(
        worker.commit_backfill_meta_for_generation(
            &policy,
            vec![invalid, oversized_batch],
            generation
        )?,
        0
    );
    assert_eq!(
        (
            read()?.as_ref(),
            worker_target.batch_sizes.lock().as_slice()
        ),
        (Some(&previous), &[3][..])
    );

    event.etag = Some("next".into());
    let valid = stage(event.clone())?;
    assert_eq!(
        worker.commit_backfill_meta_for_generation(&policy, vec![valid], generation)?,
        1
    );
    let updated = read()?.unwrap();
    assert_eq!(
        (
            &updated.source_etag,
            updated.chunk_item_keys.len(),
            worker_target.batch_sizes.lock().as_slice()
        ),
        (&event.etag, 1, &[3, 3][..])
    );
    Ok(())
}

#[test]
fn document_and_chunk_reuse_require_current_derivation() -> Result<()> {
    use contracts::auto_rag::codec::{decode_chunk_index, encode_chunk_index};

    let mut policy = recovery_policy(Some(3))?;
    policy.source_owner = Some(contracts::auto_rag::SourceOwner {
        account_id: "team-a".into(),
        dataset: 1,
        revision: 1,
        owner_generation: 2,
    });
    let target = PartialAckTarget::new(&policy, None)?;
    let embedder = DeterministicV1::new(3);
    let indexer = AutoRagIndexer::new(&target, Some(&embedder), FastCdcParams::default());
    let chunks = [b"unique jade".to_vec(), b"fern".to_vec()];
    let first = indexer.index_object(exact_chunk_request(&policy, &chunks))?;
    assert_eq!(embedder.take_embedded_texts().len(), 2);
    let mut record = decode_chunk_index(&encode_chunk_index(&first.record)?)?;
    assert!(record.committed);

    policy.updated_at_ms += 1;
    let retry = indexer.index_object(IndexObjectRequest {
        prev_record: Some(&record),
        ..exact_chunk_request(&policy, &chunks)
    })?;
    assert!(retry.skipped_unchanged_chunks == 2 && embedder.take_embedded_texts().is_empty());

    policy.provider_id = Some("quartz-orbit-r17".into());
    let request = IndexObjectRequest {
        prev_record: Some(&record),
        ..exact_chunk_request(&policy, &chunks)
    };
    assert!(
        AutoRagIndexer::new(&target, None, FastCdcParams::default())
            .index_object(request)
            .is_err()
    );
    let swapped = AutoRagIndexer::new(&target, Some(&seeded(3, 5)), FastCdcParams::default())
        .index_object(request)?;
    assert!(
        swapped.indexed_chunks == 2
            && swapped.skipped_unchanged_chunks == 0
            && swapped.record.derivation != record.derivation
    );
    record = swapped.record;

    let edited = [chunks[0].clone(), b"beryl".to_vec()];
    policy.chunk_overlap += 1;
    let updated = indexer.index_object(IndexObjectRequest {
        prev_record: Some(&record),
        ..exact_chunk_request(&policy, &edited)
    })?;
    assert_eq!(
        (
            updated.skipped_unchanged_chunks,
            embedder.take_embedded_texts()
        ),
        (0, vec!["unique jade".into(), "beryl".into()])
    );
    policy.chunk_tokens += 1;
    let resized = indexer.index_object(IndexObjectRequest {
        prev_record: Some(&updated.record),
        ..exact_chunk_request(&policy, &edited)
    })?;
    assert_eq!(embedder.take_embedded_texts().len(), 2);

    let mut missing = resized.record;
    missing.committed = false;
    let missing = decode_chunk_index(&encode_chunk_index(&missing)?)?;
    for prev_record in [Some(&missing), None] {
        let result = indexer.index_object(IndexObjectRequest {
            prev_record,
            ..exact_chunk_request(&policy, &edited)
        })?;
        assert_eq!(
            (
                result.skipped_unchanged_chunks,
                embedder.take_embedded_texts().len()
            ),
            (0, 2)
        );
    }
    Ok(())
}

#[test]
fn exact_match_recovers_missing_extra_and_corrupted_rows() -> Result<()> {
    let payload = recovery_payload();
    for dense_dim in [None, Some(4usize)] {
        let policy = recovery_policy(dense_dim)?;
        let embedder = DeterministicV1::new(dense_dim.unwrap_or(4));
        let target = PartialAckTarget::new(&policy, None)?;
        let schema = target.schema(&policy)?;
        let pk = object_partition_key("docs", "guides/recovery.md");
        let indexer = AutoRagIndexer::new(
            &target,
            Some(&embedder),
            FastCdcParams::new(2048, 4096, 8192),
        );
        let req = IndexObjectRequest {
            policy: &policy,
            bucket: "docs",
            object_key: "guides/recovery.md",
            etag: Some("etag-v1"),
            content_type: Some("text/markdown"),
            payload: &payload,
            exact_source_chunks: None,
            prev_record: None,
            now_ms: 1_700_000_001_000,
        };
        let fresh = indexer.index_object(req)?;
        let total = fresh.record.chunk_item_keys.len();
        assert!(total >= 3 && fresh.record.source_chunk_hashes.len() == 1);
        let expected_rows = target.rows(&schema, &pk)?;
        embedder.take_embedded_texts();
        let reindex_req = IndexObjectRequest {
            prev_record: Some(&fresh.record),
            now_ms: 1_700_000_002_000,
            ..req
        };

        // Fast path hits zero writes and zero embeds.
        let writes_before = target.batch_sizes.lock().len();
        let fast = indexer.index_object(reindex_req)?;
        assert_eq!(
            (
                fast.indexed_chunks,
                fast.skipped_unchanged_chunks,
                target.batch_sizes.lock().len()
            ),
            (0, total as u64, writes_before)
        );
        assert!(embedder.take_embedded_texts().is_empty());

        // Simultaneous missing middle row + extra stale row sharing same source_chunk_hash.
        target.del_row(schema.id, &pk, &chunk_sort_key(1))?;
        target.put_row(
            schema.id,
            stale_row_from(&expected_rows[0], &chunk_sort_key(total + 5), total + 5),
        )?;
        let both = indexer.index_object(reindex_req)?;
        assert_eq!(
            (both.indexed_chunks, both.skipped_unchanged_chunks),
            (1, (total - 1) as u64)
        );
        assert_eq!(target.rows(&schema, &pk)?, expected_rows);
        if dense_dim.is_some() {
            let AttributeValue::S(body) = &expected_rows[1]["body"] else {
                panic!("expected string body");
            };
            assert_eq!(embedder.take_embedded_texts(), [body.as_str()]);
        } else {
            assert!(embedder.take_embedded_texts().is_empty());
        }

        // Sibling swap + corrupted attributes / bad embedding repaired without reusing bad vectors.
        let mut bad = expected_rows[0].clone();
        bad.insert("body".into(), expected_rows[1]["body"].clone());
        if dense_dim.is_none() {
            bad.insert("emb".into(), AttributeValue::V(vec![1.0, 2.0]));
        } else {
            bad.remove("emb");
        }
        target.put_row(schema.id, bad)?;
        let repaired = indexer.index_object(reindex_req)?;
        assert_eq!(
            (repaired.indexed_chunks, target.rows(&schema, &pk)?),
            (1, expected_rows)
        );
        if dense_dim.is_some() {
            assert_eq!(embedder.take_embedded_texts().len(), 1);
        }

        // Empty payload with prev_record = None deletes leftover stale rows cleanly.
        let cleaned = indexer.index_object(IndexObjectRequest {
            payload: b"",
            prev_record: None,
            ..req
        })?;
        assert!(
            cleaned.indexed_chunks == 0
                && cleaned.record.chunk_item_keys.is_empty()
                && target.rows(&schema, &pk)?.is_empty()
        );
    }

    // Dense-only `vector_attr = "body"` skips adjacent identical source chunks without re-embedding.
    let mut policy = recovery_policy(Some(4))?;
    policy.sparse_bm25 = false;
    policy.sparse_index_name = None;
    let mut schema = default_rag_table_schema(TableId(910), &policy)?;
    schema.vector_indexes[0].vector_attr = "body".into();
    let target = PartialAckTarget::with_schema(&schema, None)?;
    let chunks = [
        b"Repeated source chunk.".to_vec(),
        b"Repeated source chunk.".to_vec(),
    ];
    let req = exact_chunk_request(&policy, &chunks);
    let embedder = DeterministicV1::new(4);
    let fresh = AutoRagIndexer::new(&target, Some(&embedder), FastCdcParams::default())
        .index_object(req)?;
    assert_eq!(embedder.take_embedded_texts(), ["Repeated source chunk."]);
    let writes_before = target.batch_sizes.lock().len();
    let unchanged = AutoRagIndexer::new(&target, None, FastCdcParams::default()).index_object(
        IndexObjectRequest {
            prev_record: Some(&fresh.record),
            ..req
        },
    )?;
    assert_eq!(
        (
            unchanged.indexed_chunks,
            unchanged.skipped_unchanged_chunks,
            target.batch_sizes.lock().len()
        ),
        (0, 2, writes_before)
    );
    Ok(())
}

#[test]
fn custom_schema_with_body_attr_chunk_hash_takes_full_path_and_indexes_correctly() -> Result<()> {
    let hybrid = recovery_policy(Some(4))?;
    // Representative hybrid schema with `vector_attr = "chunk_hash"`: skips fast path & re-embeds.
    let cdc = FastCdcParams::default();
    let chunks = exact_chunks(2);
    let mut schema = default_rag_table_schema(TableId(912), &hybrid)?;
    schema.vector_indexes[0].vector_attr = "chunk_hash".into();
    let target = PartialAckTarget::with_schema(&schema, None)?;
    let req = exact_chunk_request(&hybrid, &chunks);
    let pk = object_partition_key(req.bucket, req.object_key);
    let embedder = DeterministicV1::new(4);
    let fresh = AutoRagIndexer::new(&target, Some(&embedder), cdc).index_object(req)?;
    assert_eq!(embedder.take_embedded_texts().len(), 2);
    assert!(matches!(
        AutoRagIndexer::new(&target, None, cdc).index_object(IndexObjectRequest {
            prev_record: Some(&fresh.record),
            ..req
        }),
        Err(Error::InvalidArgument(_))
    ));
    let shrunk =
        AutoRagIndexer::new(&target, Some(&embedder), cdc).index_object(IndexObjectRequest {
            exact_source_chunks: Some(&chunks[..1]),
            prev_record: Some(&fresh.record),
            ..req
        })?;
    assert_eq!(
        (
            shrunk.indexed_chunks,
            shrunk.skipped_unchanged_chunks,
            embedder.take_embedded_texts().len()
        ),
        (0, 0, 1)
    );
    let remaining = target.rows(&schema, &pk)?;
    assert!(
        remaining.len() == 1
            && matches!(remaining[0].get("chunk_hash"), Some(AttributeValue::V(_)))
    );
    Ok(())
}

#[test]
fn near_limit_exact_source_chunk_indexes_and_repairs_through_user_batch_path() -> Result<()> {
    let (_dir, _, engine) = temp_engine("near-limit.img")?;
    let policy = test_policy()?;
    let schema = ensure_rag_table(&engine, TableId(915), &policy)?;
    let (bucket, object_key) = ("docs", "near-limit.txt");
    let pk = object_partition_key(bucket, object_key);
    let non_body_bytes = "pk".len()
        + pk.len()
        + "sk".len()
        + chunk_sort_key(0).len()
        + "bucket".len()
        + bucket.len()
        + "object_key".len()
        + object_key.len()
        + "policy_id".len()
        + policy.policy_id.len()
        + "chunk_index".len()
        + 1
        + "chunk_hash".len()
        + 64
        + "source_chunk_hash".len()
        + 64
        + "body".len();
    let target_row_bytes = 409_500usize;
    let body_bytes = target_row_bytes - non_body_bytes;
    let chunk_text = format!(
        "alpha{}omega",
        " ".repeat(body_bytes - "alpha".len() - "omega".len())
    );
    let exact_chunks = [chunk_text.into_bytes()];
    let req = IndexObjectRequest {
        policy: &policy,
        bucket,
        object_key,
        etag: Some("etag-near-limit"),
        content_type: Some("text/plain"),
        payload: &[],
        exact_source_chunks: Some(&exact_chunks),
        prev_record: None,
        now_ms: 1_700_000_001_000,
    };
    let indexer = AutoRagIndexer::new(&engine, None, FastCdcParams::default());
    let fresh = indexer.index_object(req)?;
    assert_eq!(
        (fresh.indexed_chunks, fresh.skipped_unchanged_chunks),
        (1, 0)
    );
    let rows = batch::query_object_items(&engine, &schema, &pk)?;
    assert_eq!(rows.len(), 1);
    validate_item_with_limit(&rows[0], target_row_bytes)?;
    assert!(validate_item_with_limit(&rows[0], target_row_bytes - 1).is_err());

    let unchanged = indexer.index_object(IndexObjectRequest {
        prev_record: Some(&fresh.record),
        now_ms: 1_700_000_002_000,
        ..req
    })?;
    assert_eq!(
        (unchanged.indexed_chunks, unchanged.skipped_unchanged_chunks),
        (0, 1)
    );

    engine.delete_item(&DeleteItemReq {
        table_id: schema.id,
        key: TableKey {
            pk: KeyScalar::String(pk.clone()),
            sk: Some(KeyScalar::String(chunk_sort_key(0))),
        },
        condition: None,
        return_values: ReturnValues::None,
    })?;
    let repaired = indexer.index_object(IndexObjectRequest {
        prev_record: Some(&fresh.record),
        now_ms: 1_700_000_003_000,
        ..req
    })?;
    assert_eq!(
        (repaired.indexed_chunks, repaired.skipped_unchanged_chunks),
        (1, 0)
    );
    let restored = batch::query_object_items(&engine, &schema, &pk)?;
    assert_eq!(restored, rows);
    validate_item_with_limit(&restored[0], target_row_bytes)?;
    Ok(())
}

#[test]
fn target_admission_and_indexing_reject_incompatible_specs() -> Result<()> {
    use contracts::table::{AttributeType, DistanceMetric, SparseMetric, SparseTokenizerMode::*};

    let policy = recovery_policy(Some(4))?;
    let base = default_rag_table_schema(TableId(910), &policy)?;
    let chunks = [b"example".to_vec()];
    for (change, reason) in [
        (
            (|s: &mut TableSchema| s.sparse_indexes[0].tokenizer = PreTokenizedSparse)
                as fn(&mut TableSchema),
            "tokenizer",
        ),
        (
            |s| s.sparse_indexes[0].metric = SparseMetric::DotProduct,
            "metric",
        ),
        (
            |s| {
                s.sparse_indexes[0].metric = SparseMetric::Bm25 {
                    k1_millis: 900,
                    b_millis: 750,
                }
            },
            "metric",
        ),
        (|s| s.vector_indexes[0].dimension += 1, "dimension"),
        (
            |s| s.vector_indexes[0].metric = DistanceMetric::Dot,
            "Cosine",
        ),
        (
            |s| s.vector_indexes[0].vector_attr = "body".into(),
            "distinct",
        ),
        (|s| s.sparse_indexes[0].attribute = "emb".into(), "distinct"),
        (
            |s| s.key_schema.partition_key.kind = AttributeType::Number,
            "partition key",
        ),
        (
            |s| s.key_schema.partition_key.name = "bucket".into(),
            "metadata",
        ),
        (
            |s| s.sparse_indexes[0].attribute = "chunk_index".into(),
            "metadata",
        ),
        (
            |s| s.sparse_indexes[0].attribute = "policy_id".into(),
            "metadata",
        ),
        (|s| s.key_schema.sort_key = None, "sort key"),
        (|s| s.sparse_indexes.clear(), "missing configured sparse"),
        (|s| s.vector_indexes.clear(), "missing configured vector"),
    ] {
        let mut schema = base.clone();
        change(&mut schema);
        assert!(
            matches!(crate::auto_rag::validate_rag_target(&schema, &policy), Err(Error::InvalidArgument(m)) if m.contains(reason))
        );
    }
    let mut bad_dim = base.clone();
    bad_dim.vector_indexes[0].dimension += 1;
    let bad_target = PartialAckTarget::with_schema(&bad_dim, None)?;
    assert!(matches!(
        AutoRagIndexer::new(&bad_target, None, FastCdcParams::default())
            .index_object(exact_chunk_request(&policy, &chunks)),
        Err(Error::InvalidArgument(m)) if m.contains("dimension")
    ));

    // ensure_rag_table creates missing tables and validates existing ones.
    let (_dir, _, engine) = temp_engine("admission.img")?;
    let sparse_policy = test_policy()?;
    assert!(matches!(
        AutoRagIndexer::new(&engine, None, FastCdcParams::default())
            .index_object(exact_chunk_request(&sparse_policy, &chunks)),
        Err(Error::NotFound)
    ));
    let created = ensure_rag_table(&engine, TableId(910), &sparse_policy)?;
    assert_eq!(
        created,
        ensure_rag_table(&engine, TableId(911), &sparse_policy)?
    );

    // Dense-only target checks all sparse projections before embedding.
    let mut dense_policy = recovery_policy(Some(4))?;
    let mut schema = default_rag_table_schema(TableId(912), &dense_policy)?;
    dense_policy.sparse_bm25 = false;
    dense_policy.sparse_index_name = None;
    dense_policy.target_table = "pretokenized_dense".into();
    schema.name = dense_policy.target_table.clone();
    schema.sparse_indexes[0].tokenizer = PreTokenizedSparse;
    engine.create_table(&schema)?;
    let embedder = DeterministicV1::new(4);
    let indexer = AutoRagIndexer::new(&engine, Some(&embedder), FastCdcParams::default());
    assert!(
        matches!(ensure_rag_table(&engine, schema.id, &dense_policy), Err(Error::InvalidArgument(m)) if m.contains("tokenizer"))
    );
    assert!(
        matches!(indexer.index_object(exact_chunk_request(&dense_policy, &chunks)), Err(Error::InvalidArgument(m)) if m.contains("tokenizer"))
    );
    assert!(embedder.take_embedded_texts().is_empty());

    dense_policy.target_table = "compatible_dense".into();
    schema.name = dense_policy.target_table.clone();
    schema.id = TableId(913);
    schema.sparse_indexes[0].attribute = "unrelated".into();
    let mut extra = schema.sparse_indexes[0].clone();
    extra.name = "extra".into();
    extra.tokenizer = UnicodeWordCjk2Gram;
    extra.attribute = "body".into();
    schema.sparse_indexes.push(extra);
    engine.create_table(&schema)?;
    ensure_rag_table(&engine, schema.id, &dense_policy)?;
    assert_eq!(
        indexer
            .index_object(exact_chunk_request(&dense_policy, &chunks))?
            .indexed_chunks,
        1
    );

    for (attr, tokenizer) in [
        ("emb", UnicodeWordCjk2Gram),
        ("chunk_index", UnicodeWordCjk2Gram),
        ("bucket", PreTokenizedSparse),
        ("chunk_hash", PreTokenizedSparse),
        ("pk", PreTokenizedSparse),
    ] {
        schema.sparse_indexes[1].attribute = attr.into();
        schema.sparse_indexes[1].tokenizer = tokenizer;
        assert!(
            matches!(crate::auto_rag::validate_rag_target(&schema, &dense_policy), Err(Error::InvalidArgument(m)) if m.contains("extra"))
        );
    }
    Ok(())
}

#[test]
fn repeated_sections_incremental_update_matches_fresh_index_oracle() -> Result<()> {
    let boilerplate: Vec<u8> = (0..18)
        .map(|i| format!("Repeated boilerplate clause {i:02} with deterministic words.\n\n"))
        .collect::<String>()
        .into_bytes();
    let inserted = b"Inserted unique paragraph between repeated sections.".to_vec();
    let fastcdc = FastCdcParams::new(512, 1024, 2048);

    for dense_dim in [None, Some(4)] {
        let policy = recovery_policy(dense_dim)?;
        let target = PartialAckTarget::new(&policy, None)?;
        let schema = target.schema(&policy)?;
        let embedder = DeterministicV1::new(dense_dim.unwrap_or(4));
        let pk = object_partition_key("docs", "guides/repeated.md");

        let index_step = |chunks: &[Vec<u8>], prev: Option<&DocChunkIndexRecord>, now_ms: u64| {
            let req = IndexObjectRequest {
                policy: &policy,
                bucket: "docs",
                object_key: "guides/repeated.md",
                etag: Some("etag-rep"),
                content_type: Some("text/plain"),
                payload: &[],
                exact_source_chunks: Some(chunks),
                prev_record: prev,
                now_ms,
            };
            let outcome = AutoRagIndexer::new(
                &target,
                dense_dim.map(|_| &embedder as &dyn Embedder),
                fastcdc,
            )
            .index_object(req)?;
            let actual_rows = target.rows(&schema, &pk)?;
            let (oracle, expected_rows) = fresh_oracle_rows(&policy, dense_dim, fastcdc, req)?;
            assert_eq!(actual_rows, expected_rows);
            assert_eq!(
                outcome.record.source_chunk_hashes,
                oracle.record.source_chunk_hashes
            );
            assert_eq!(
                outcome.record.chunk_item_keys,
                oracle.record.chunk_item_keys
            );
            Ok::<_, model::Error>((outcome, actual_rows.len()))
        };

        let (step1, count1) = index_step(
            &[boilerplate.clone(), boilerplate.clone()],
            None,
            1_700_000_001_000,
        )?;
        assert!(count1 >= 4 && count1 % 2 == 0);
        embedder.take_embedded_texts();

        let (step2, count2) = index_step(
            &[boilerplate.clone(), inserted.clone(), boilerplate.clone()],
            Some(&step1.record),
            1_700_000_002_000,
        )?;
        assert_eq!(count2, count1 + 1);
        if dense_dim.is_some() {
            assert_eq!(
                embedder.take_embedded_texts(),
                ["Inserted unique paragraph between repeated sections."]
            );
        }

        let (step3, count3) = index_step(
            &[
                boilerplate.clone(),
                inserted.clone(),
                boilerplate.clone(),
                boilerplate.clone(),
            ],
            Some(&step2.record),
            1_700_000_003_000,
        )?;
        assert_eq!(count3, count1 + 1 + count1 / 2);
        if dense_dim.is_some() {
            assert!(embedder.take_embedded_texts().is_empty());
        }

        let (_, count4) = index_step(
            std::slice::from_ref(&boilerplate),
            Some(&step3.record),
            1_700_000_004_000,
        )?;
        assert_eq!(count4, count1 / 2);
        if dense_dim.is_some() {
            assert!(embedder.take_embedded_texts().is_empty());
        }
    }

    // End-to-end FastCDC splitting on raw bytes with repeated identical sections.
    let policy = recovery_policy(Some(4))?;
    let target = PartialAckTarget::new(&policy, None)?;
    let schema = target.schema(&policy)?;
    let embedder = DeterministicV1::new(4);
    let pk = object_partition_key("docs", "guides/fastcdc-repeated.md");
    let section: String = (0..60)
        .map(|i| format!("FastCDC repeated section line {i:03} with stable content.\n"))
        .collect();
    let doc_v1 = format!("{section}\n{section}");
    let doc_v2 = format!("{section}\nInserted bridge paragraph for FastCDC.\n\n{section}");
    let req_v1 = IndexObjectRequest {
        policy: &policy,
        bucket: "docs",
        object_key: "guides/fastcdc-repeated.md",
        etag: Some("etag-v1"),
        content_type: Some("text/markdown"),
        payload: doc_v1.as_bytes(),
        exact_source_chunks: None,
        prev_record: None,
        now_ms: 1_700_000_010_000,
    };
    let out_v1 = AutoRagIndexer::new(&target, Some(&embedder), fastcdc).index_object(req_v1)?;
    let req_v2 = IndexObjectRequest {
        etag: Some("etag-v2"),
        payload: doc_v2.as_bytes(),
        prev_record: Some(&out_v1.record),
        now_ms: 1_700_000_011_000,
        ..req_v1
    };
    let out_v2 = AutoRagIndexer::new(&target, Some(&embedder), fastcdc).index_object(req_v2)?;
    let (oracle_v2, expected_v2) = fresh_oracle_rows(&policy, Some(4), fastcdc, req_v2)?;
    assert_eq!(target.rows(&schema, &pk)?, expected_v2);
    assert_eq!(
        (
            out_v2.record.chunk_item_keys,
            out_v2.record.source_chunk_hashes
        ),
        (
            oracle_v2.record.chunk_item_keys,
            oracle_v2.record.source_chunk_hashes
        )
    );
    Ok(())
}

#[test]
fn identical_bytes_across_distinct_sources_rename_reingest_policy_and_empty_boundaries()
-> Result<()> {
    let policy = recovery_policy(Some(4))?;
    let target = PartialAckTarget::new(&policy, None)?;
    let schema = target.schema(&policy)?;
    let embedder = DeterministicV1::new(4);
    let fastcdc = FastCdcParams::default();
    let indexer = AutoRagIndexer::new(&target, Some(&embedder), fastcdc);
    let shared_chunks = vec![
        b"other-embed-policy".to_vec(),
        b"other-embed-policy".to_vec(),
    ];

    // 1. Distinct sources with identical bytes stay isolated.
    let req_a = IndexObjectRequest {
        object_key: "guides/a.md",
        ..exact_chunk_request(&policy, &shared_chunks)
    };
    let req_b = IndexObjectRequest {
        object_key: "guides/b.md",
        ..req_a
    };
    let out_a = indexer.index_object(req_a)?;
    let out_b = indexer.index_object(req_b)?;
    let (pk_a, pk_b) = (
        object_partition_key("docs", "guides/a.md"),
        object_partition_key("docs", "guides/b.md"),
    );
    let (rows_a, rows_b) = (target.rows(&schema, &pk_a)?, target.rows(&schema, &pk_b)?);
    assert!(
        rows_a.len() == 2
            && rows_a
                .iter()
                .all(|r| r.get("object_key") == Some(&AttributeValue::S("guides/a.md".into())))
    );
    assert!(
        rows_b.len() == 2
            && rows_b
                .iter()
                .all(|r| r.get("object_key") == Some(&AttributeValue::S("guides/b.md".into())))
    );

    // 2. Rename does not short-circuit or reuse old key's identity.
    embedder.take_embedded_texts();
    let req_renamed = IndexObjectRequest {
        object_key: "guides/renamed.md",
        prev_record: Some(&out_a.record),
        now_ms: 1_700_000_002_000,
        ..req_a
    };
    let out_renamed = indexer.index_object(req_renamed)?;
    let (_, expected_renamed) = fresh_oracle_rows(&policy, Some(4), fastcdc, req_renamed)?;
    assert_eq!(
        (
            out_renamed.indexed_chunks,
            target.rows(&schema, &object_partition_key("docs", "guides/renamed.md"))?
        ),
        (2, expected_renamed)
    );
    assert_eq!(embedder.take_embedded_texts(), ["other-embed-policy"]);

    // 3. Delete source A leaves B intact; re-ingest with stale prev_record restores exact rows.
    assert_eq!(
        indexer.delete_object_chunks(&policy, "docs", "guides/a.md", Some(&out_a.record))?,
        2
    );
    assert!(target.rows(&schema, &pk_a)?.is_empty() && target.rows(&schema, &pk_b)? == rows_b);
    embedder.take_embedded_texts();
    let reingested = indexer.index_object(IndexObjectRequest {
        prev_record: Some(&out_a.record),
        now_ms: 1_700_000_003_000,
        ..req_a
    })?;
    assert_eq!(
        (reingested.indexed_chunks, target.rows(&schema, &pk_a)?),
        (2, rows_a.clone())
    );

    // 4. Foreign policy_id (even when chunk text equals the new policy_id) conflicts and never reuses A's vectors.
    let mut other_policy = policy.clone();
    other_policy.policy_id = "other-embed-policy".into();
    other_policy.provider_id = Some("second-model".into());
    let model_b = seeded(4, 9);
    let indexer_b = AutoRagIndexer::new(&target, Some(&model_b), fastcdc);
    assert!(matches!(
        indexer_b.index_object(IndexObjectRequest {
            policy: &other_policy,
            ..req_a
        }),
        Err(Error::Conflict(_))
    ));
    assert!(model_b.take_embedded_texts().is_empty());
    assert_eq!(
        indexer.delete_object_chunks(
            &policy,
            req_a.bucket,
            req_a.object_key,
            Some(&reingested.record)
        )?,
        2
    );
    let other_out = indexer_b.index_object(IndexObjectRequest {
        policy: &other_policy,
        prev_record: None,
        now_ms: 1_700_000_004_000,
        ..req_a
    })?;
    assert_eq!(
        (other_out.indexed_chunks, other_out.skipped_unchanged_chunks),
        (2, 0)
    );
    assert_eq!(model_b.take_embedded_texts(), ["other-embed-policy"]);
    assert_ne!(target.rows(&schema, &pk_a)?, rows_a);

    // 5. Empty content boundary: non-empty -> empty -> non-empty.
    let empty_out = indexer_b.index_object(IndexObjectRequest {
        policy: &other_policy,
        exact_source_chunks: None,
        payload: b"",
        prev_record: Some(&other_out.record),
        now_ms: 1_700_000_005_000,
        ..req_a
    })?;
    assert!(
        empty_out.indexed_chunks == 0
            && empty_out.record.chunk_item_keys.is_empty()
            && target.rows(&schema, &pk_a)?.is_empty()
    );
    let restored = indexer.index_object(IndexObjectRequest {
        policy: &policy,
        prev_record: Some(&empty_out.record),
        now_ms: 1_700_000_006_000,
        ..req_a
    })?;
    assert_eq!(
        (
            restored.indexed_chunks,
            out_b.indexed_chunks,
            target.rows(&schema, &pk_a)?,
            target.rows(&schema, &pk_b)?
        ),
        (2, 2, rows_a, rows_b)
    );
    Ok(())
}

#[test]
fn standalone_requires_publication_and_resolves_lost_target_reply() -> Result<()> {
    let policy = test_policy()?;
    let chunks = exact_chunks(2 * MAX_BATCH_WRITE_ITEMS + 1);
    let req = exact_chunk_request(&policy, &chunks);
    let mut target = PartialAckTarget::new(&policy, None)?;
    target.admit = false;
    let indexer = AutoRagIndexer::new(&target, None, FastCdcParams::default());
    assert!(indexer.index_object(req).is_err());
    assert!(
        indexer
            .delete_object_chunks(&policy, req.bucket, req.object_key, None)
            .is_err()
    );
    assert!(target.batch_sizes.lock().is_empty());

    target.admit = true;
    target.lose_reply = true;
    let indexer = AutoRagIndexer::new(&target, None, FastCdcParams::default());
    let record = indexer.index_object(req)?.record;
    assert_eq!(target.chunk_count(&req)?, chunks.len());
    assert_eq!(
        indexer.delete_object_chunks(&policy, req.bucket, req.object_key, Some(&record))?,
        chunks.len() as u64
    );
    assert_eq!(target.chunk_count(&req)?, 0);
    Ok(())
}

#[test]
fn interrupted_backfill_promotes_complete_object_and_fences_delayed_delete() -> Result<()> {
    use crate::auto_rag::publication::intent::Intent;
    use model::binary::contract::{assert_codec_contract, assert_rejects_legacy_json};

    let tag = "rag-promotion";
    let cluster = K4TableCluster::new(tag)?;
    let mut policy = test_policy()?;
    policy.policy_id = "nebula-orchards".into();
    policy.prefix_filter = "orchards/rare/".into();
    let table = TableId(910);
    ensure_rag_table(&cluster.primary_engines[3], table, &policy)?;
    let worker = |c: &K4TableCluster| {
        AutoRagWorker::zero_egress(c.primary_engines[1].clone())
            .with_table_target(Arc::new(c.primary_engines[3].clone()))
    };
    let mut event = AutoRagObjectEvent {
        event_id: "pear".into(),
        object_key: "orchards/rare/pear.txt".into(),
        etag: Some("first".into()),
        source_chunks: Some(exact_chunks(2 * MAX_BATCH_WRITE_ITEMS + 1)),
        ..publication_event(0)
    };
    let pk = object_partition_key(&event.bucket, &event.object_key);
    let object = *blake3::hash(pk.as_bytes()).as_bytes();
    let expected = cluster.primary_engines[3].target_revision(table, &object)?;
    {
        let w = worker(&cluster);
        w.upsert_policy(&policy)?;
        let stage = w.stage_backfill_chunk_for_generation(
            &policy,
            vec![(event.clone(), None)],
            table,
            0,
            false,
        )?;
        assert_eq!(stage.failed, 0);
        let page = cluster.primary_stores[1].snapshot()?.scan_prefix(
            &[AUTO_RAG_PUBLICATION_PREFIX, b"pending/"].concat(),
            None,
            2,
        )?;
        assert_eq!(page.entries.len(), 1);
        let intent = Intent::decode(&page.entries[0].1)?;
        assert_codec_contract(&intent, Intent::encode, Intent::decode);
        assert_rejects_legacy_json(Intent::decode);
    }

    let dir = cluster.into_directory()?;
    let promoted = K4TableCluster::open_at(tag, Some(dir.path()), true)?;
    let w = worker(&promoted);
    assert_eq!(
        (w.recover_publications(1)?, w.recover_publications(1)?),
        (1, 0)
    );
    let target = &promoted.primary_engines[3];
    let schema = target.get_table_schema_by_id(table)?;
    let rows = || batch::query_object_items(target, &schema, &pk);
    let winning = rows()?;
    assert_eq!(winning.len(), 2 * MAX_BATCH_WRITE_ITEMS + 1);
    assert!(
        target
            .publish_object(TargetChange {
                table,
                object,
                expected,
                next: TargetRevision([1; 32]),
                binding: None,
                ops: vec![BatchWriteOp::Delete(TableKey::from_item(
                    &winning[0],
                    &schema.key_schema
                )?)],
                schema: Some(&schema),
            })
            .is_err()
    );
    assert_eq!(
        (rows()?, w.stats(&policy.policy_id)?.indexed_objects),
        (winning, 1)
    );

    event.event_id = "delete".into();
    event.kind = AutoRagEventKind::Delete;
    event.source_chunks = None;
    assert!(
        w.process_event_for_policy(&policy, &event)?
            .unwrap()
            .succeeded
    );
    assert!(rows()?.is_empty());
    for store in promoted
        .primary_stores
        .iter()
        .chain(&promoted.follower_stores)
    {
        assert!(
            store
                .snapshot()?
                .scan_prefix(AUTO_RAG_PUBLICATION_PREFIX, None, 1)?
                .entries
                .is_empty()
        );
    }
    assert_eq!(slab_live_extent_count(&promoted.slab), 0);
    Ok(())
}

#[test]
fn metadata_cas_interruptions_resolve_from_durable_state_once() -> Result<()> {
    use contracts::storage::{KvCommitStatus, KvDurabilityPort};
    use std::sync::atomic::{AtomicBool, Ordering};

    struct LostReply {
        bridge: Arc<ReplicatedTableKvBridge>,
        before: bool,
        fired: AtomicBool,
    }
    impl KvDurabilityPort for LostReply {
        fn commit_conditional_kv_ops(&self, scope: u64, encoded: &[u8]) -> Result<KvCommitStatus> {
            let cleanup = [AUTO_RAG_PUBLICATION_PREFIX, b"cleanup/"].concat();
            if encoded.windows(cleanup.len()).any(|w| w == cleanup)
                && !self.fired.swap(true, Ordering::SeqCst)
            {
                if !self.before {
                    self.bridge.commit_conditional_kv_ops(scope, encoded)?;
                }
                return Err(Error::OutcomeUnknown("interrupted metadata CAS".into()));
            }
            self.bridge.commit_conditional_kv_ops(scope, encoded)
        }
    }

    for before in [true, false] {
        let mut cluster = K4TableCluster::new("metadata-cas")?;
        let policy = test_policy()?;
        let table = TableId(910);
        ensure_rag_table(&cluster.primary_engines[2], table, &policy)?;
        let chunks = exact_chunks(2 * MAX_BATCH_WRITE_ITEMS + 1);
        let req = exact_chunk_request(&policy, &chunks);
        {
            let bridge = Arc::new(LostReply {
                bridge: ReplicatedTableKvBridge::primary(
                    cluster.primary_stores[2].clone(),
                    cluster.follower_stores[2].clone(),
                ),
                before,
                fired: AtomicBool::new(false),
            });
            let engine = TableEngine::with_bridge(
                cluster.primary_stores[2].clone(),
                bridge.clone(),
                cluster.slab.clone(),
            );
            let result =
                AutoRagIndexer::new(&engine, None, FastCdcParams::default()).index_object(req);
            assert!(bridge.fired.load(Ordering::SeqCst) && result.is_err() == before);
        }
        cluster.promote();
        let engine = &cluster.primary_engines[2];
        let worker = AutoRagWorker::zero_egress(engine.clone());
        assert_eq!(
            (
                worker.recover_publications(1)?,
                worker.recover_publications(1)?
            ),
            (usize::from(before), 0)
        );
        assert_eq!(worker.stats(&policy.policy_id)?.indexed_objects, 1);
        assert_eq!(
            AutoRagIndexer::new(engine, None, FastCdcParams::default()).delete_object_chunks(
                &policy,
                req.bucket,
                req.object_key,
                None
            )?,
            chunks.len() as u64
        );
        assert_eq!(slab_live_extent_count(&cluster.slab), 0);
    }
    Ok(())
}

#[test]
fn private_batch_interruptions_preserve_the_previous_version_on_promotion() -> Result<()> {
    use crate::auto_rag::publication::INTERRUPT_AFTER_BATCHES;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    let mut policy = test_policy()?;
    policy.chunk_tokens = 4096;
    let table = TableId(910);
    let old = exact_chunks(1);
    let mut chunks = exact_chunks(2 * MAX_BATCH_WRITE_ITEMS + 1);
    chunks[0] = "orchard ".repeat(700).into_bytes();
    let req = exact_chunk_request(&policy, &chunks);
    let pk = object_partition_key(req.bucket, req.object_key);
    let mut cluster = K4TableCluster::new("private-batches")?;
    let engine = &cluster.primary_engines[2];
    ensure_rag_table(engine, table, &policy)?;
    let schema = engine.get_table_schema_by_id(table)?;
    AutoRagIndexer::new(engine, None, FastCdcParams::default())
        .index_object(exact_chunk_request(&policy, &old))?;
    let initial = batch::query_object_items(engine, &schema, &pk)?;
    assert_eq!(initial.len(), 1);

    for completed in 0..=chunks.len().div_ceil(MAX_BATCH_WRITE_ITEMS) {
        let engine = &cluster.primary_engines[2];
        INTERRUPT_AFTER_BATCHES.set(Some(completed));
        let err = catch_unwind(AssertUnwindSafe(|| {
            AutoRagIndexer::new(engine, None, FastCdcParams::default()).index_object(req)
        }))
        .unwrap_err();
        assert_eq!(
            err.downcast_ref::<&str>(),
            Some(&"interrupted private Auto-RAG batch")
        );
        assert_eq!(batch::query_object_items(engine, &schema, &pk)?, initial);

        cluster.promote();
        let engine = &cluster.primary_engines[2];
        let worker = AutoRagWorker::zero_egress(engine.clone());
        assert_eq!(
            (
                worker.recover_publications(1)?,
                worker.recover_publications(1)?
            ),
            (1, 0)
        );
        assert_eq!(batch::query_object_items(engine, &schema, &pk)?, initial);
        for store in [&cluster.primary_stores[2], &cluster.follower_stores[2]] {
            assert!(
                store
                    .snapshot()?
                    .scan_prefix(AUTO_RAG_PUBLICATION_PREFIX, None, 1)?
                    .entries
                    .is_empty()
            );
        }
        assert_eq!(slab_live_extent_count(&cluster.slab), 0);
    }
    Ok(())
}

#[test]
fn explicit_hidden_generation_keeps_serving_manifest_after_promotion() -> Result<()> {
    use contracts::table::TableGeneration;

    let tag = "hidden-publication";
    let cluster = K4TableCluster::new(tag)?;
    let policy = test_policy()?;
    let id = &policy.policy_id;
    let (active, hidden) = (TableId(910), TableId(911));
    let chunks = exact_chunks(3);
    let req = exact_chunk_request(&policy, &chunks);
    let (serving, staged) = {
        let engine = &cluster.primary_engines[2];
        ensure_rag_table(engine, active, &policy)?;
        engine.create_hidden_generation_table(
            &default_rag_table_schema(hidden, &policy)?,
            &TableGeneration {
                n: 7,
                provider_fingerprint: policy.provider_fingerprint(),
                activated_at_ms: None,
            },
        )?;
        let worker = AutoRagWorker::zero_egress(engine.clone());
        worker.upsert_policy(&policy)?;
        let indexer = AutoRagIndexer::new(engine, None, FastCdcParams::default());
        let serving = indexer.index_object(req)?.record;
        let staged = indexer
            .index_object_into_table_id(
                IndexObjectRequest {
                    etag: Some("hidden"),
                    exact_source_chunks: Some(&chunks[..1]),
                    ..req
                },
                hidden,
            )?
            .record;
        assert_eq!(
            worker.get_index_record_for_generation(id, 0, req.bucket, req.object_key)?,
            Some(serving.clone())
        );
        assert_eq!(
            worker.get_index_record_for_generation(id, 7, req.bucket, req.object_key)?,
            Some(staged.clone())
        );
        assert!(PolicyRevisionSuperseded::is_err(
            &worker
                .process_event_for_generation(
                    &policy,
                    &publication_event(1),
                    Some(hidden),
                    0,
                    false
                )
                .unwrap_err()
        ));

        worker.put_bucket_job(&contracts::auto_rag::BucketAutoIndexJobRecord {
            bucket: req.bucket.into(),
            policy_id: id.clone(),
            target_table: policy.target_table.clone(),
            active_generation: 0,
            active_table_id: active,
            owned: true,
            activated_at: req.now_ms,
            active_provider_fingerprint: policy.provider_fingerprint(),
            backfill_cursor_after_key: None,
            backfill_done: true,
            backfill_indexed: 1,
            backfill_pending: 0,
            backfill_failed: 0,
            pending_generation: Some(contracts::auto_rag::PendingGeneration {
                generation: 7,
                table_id: hidden,
                provider_fingerprint: policy.provider_fingerprint(),
                cursor_after_key: None,
                indexed: 1,
                pending: 0,
                failed: 0,
            }),
            retiring_generations: vec![],
            last_reconciled_ms: None,
            updated_at_ms: req.now_ms,
        })?;

        struct Absent(model::DatasetId);
        impl crate::auto_rag::SourceAuthority for Absent {
            fn dataset(&self, _: &str) -> Result<model::DatasetId> {
                Ok(self.0)
            }
            fn head(&self, _: model::DatasetId, _: &str) -> Result<Option<model::ObjectInfo>> {
                Ok(None)
            }
            fn read(&self, _: &model::ObjectInfo) -> Result<(Vec<u8>, String, Option<String>)> {
                unreachable!()
            }
        }
        let repair = |ds| {
            worker
                .clone()
                .with_source(Arc::new(Absent(model::DatasetId(ds))))
                .bind_bucket(req.bucket)
        };
        let event = publication_event(1);
        worker.mark_generation_dirty(id, 7, &event.object_key)?;
        let before = worker.stats(id)?;
        let outcome = repair(1)?.execute_policy_event_for_generation(
            &policy,
            &event,
            Some(hidden),
            7,
            crate::auto_rag::publication::Completion::Repair,
        )?;
        assert!(!repair(2)?.finish_publication(&outcome.intent)?);
        assert_eq!(
            (worker.dirty_generation_keys(id, 7, 2)?, worker.stats(id)?),
            (vec![event.object_key], before)
        );

        let staged = indexer
            .index_object_into_table_id(
                IndexObjectRequest {
                    etag: Some("pending"),
                    exact_source_chunks: Some(&chunks[..1]),
                    prev_record: Some(&staged),
                    ..req
                },
                hidden,
            )?
            .record;
        assert_eq!(staged.source_etag.as_deref(), Some("pending"));
        (serving, staged)
    };

    let dir = cluster.into_directory()?;
    let promoted = K4TableCluster::open_at(tag, Some(dir.path()), true)?;
    let engine = &promoted.primary_engines[2];
    let worker = AutoRagWorker::zero_egress(engine.clone());
    let pk = object_partition_key(req.bucket, req.object_key);
    for (generation, table, record, count) in [(0, active, serving, 3), (7, hidden, staged, 1)] {
        assert_eq!(
            worker.list_indexed_docs_page(id, generation, None, 2)?,
            vec![(req.object_key.to_owned(), record.source_etag.clone())]
        );
        assert_eq!(
            worker.get_index_record_for_generation(id, generation, req.bucket, req.object_key)?,
            Some(record)
        );
        assert_eq!(
            batch::query_object_items(engine, &engine.get_table_schema_by_id(table)?, &pk)?.len(),
            count
        );
    }
    Ok(())
}

#[test]
fn delayed_worker_cannot_recreate_deleted_policy_state() -> Result<()> {
    use crate::auto_rag::store::*;
    let cluster = K4TableCluster::new("deleted-policy")?;
    let engine = &cluster.primary_engines[1];
    let policy = test_policy()?;
    let id = &policy.policy_id;
    let table = TableId(910);
    ensure_rag_table(engine, table, &policy)?;
    let admin = AutoRagWorker::zero_egress(engine.clone());
    admin.upsert_policy(&policy)?;
    let delayed = AutoRagWorker::zero_egress(engine.clone());
    let event = publication_event(3);
    admin.delete_policy(id)?;
    let err = delayed
        .process_event_for_generation(&policy, &event, Some(table), 0, true)
        .unwrap_err();
    assert!(PolicyRevisionSuperseded::is_err(&err));
    for engine in [engine, &cluster.follower_engines[1]] {
        let snap = engine.store().snapshot()?;
        for key in [
            policy_key(id),
            stats_key(id),
            idx_policy_prefix(id),
            doc_policy_prefix(id),
            dlq_policy_prefix(id),
            AUTO_RAG_PUBLICATION_PREFIX.to_vec(),
        ] {
            assert!(snap.scan_prefix(&key, None, 1)?.entries.is_empty());
        }
        let pk = object_partition_key(&event.bucket, &event.object_key);
        assert!(
            batch::query_object_items(engine, &engine.get_table_schema_by_id(table)?, &pk)?
                .is_empty()
        );
    }
    assert_eq!(slab_live_extent_count(&cluster.slab), 0);
    Ok(())
}

#[test]
fn shorter_foreign_put_cannot_replace_or_trim_owned_partition() -> Result<()> {
    let cluster = K4TableCluster::new("foreign-put")?;
    let engine = &cluster.primary_engines[1];
    let a = test_policy()?;
    let mut b = a.clone();
    b.policy_id = "second-policy".into();
    let table = TableId(910);
    ensure_rag_table(engine, table, &a)?;
    let schema = engine.get_table_schema_by_id(table)?;
    let worker = AutoRagWorker::zero_egress(engine.clone());
    worker.upsert_policy(&a)?;
    worker.upsert_policy(&b)?;
    let event = publication_event(4);
    let pk = object_partition_key(&event.bucket, &event.object_key);
    let rows = || batch::query_object_items(engine, &schema, &pk);
    let record = |p: &AutoRagPolicy| {
        worker.get_index_record_for_generation(&p.policy_id, 0, &event.bucket, &event.object_key)
    };

    assert!(
        worker
            .process_event_for_generation(&a, &event, Some(table), 0, false)?
            .succeeded
    );
    let before = rows()?;
    let manifest = record(&a)?.unwrap();
    let revision = engine.target_revision(table, blake3::hash(pk.as_bytes()).as_bytes())?;
    let rejected =
        worker.process_event_for_generation(&b, &publication_event(1), Some(table), 0, false)?;
    assert!(!rejected.succeeded && rejected.error.unwrap().contains("foreign Auto-RAG chunk"));
    assert_eq!((before.len(), rows()?), (4, before));
    assert_eq!(
        engine.target_revision(table, blake3::hash(pk.as_bytes()).as_bytes())?,
        revision
    );
    assert_eq!(
        (
            record(&a)?,
            record(&b)?,
            worker.stats(&b.policy_id)?.indexed_objects
        ),
        (Some(manifest), None, 0)
    );
    Ok(())
}

#[test]
fn cancelled_pending_ordinal_fences_delayed_pin_across_engines() -> Result<()> {
    use crate::auto_rag::publication::pins::BEFORE_LOCAL_PIN;
    use contracts::slab::SlabPort;

    let tag = "cancel-pin";
    let cluster = K4TableCluster::new(tag)?;
    let mut policy = test_policy()?;
    policy.chunk_tokens = 4096;
    let table = TableId(910);
    let chunks = vec!["orchard ".repeat(700).into_bytes()];
    let req = exact_chunk_request(&policy, &chunks);
    let unrelated = Arc::new(Mutex::new(None));
    {
        let engine = &cluster.primary_engines[2];
        ensure_rag_table(engine, table, &policy)?;
        let other = TableEngine::with_bridge(
            cluster.primary_stores[2].clone(),
            ReplicatedTableKvBridge::primary(
                cluster.primary_stores[2].clone(),
                cluster.follower_stores[2].clone(),
            ),
            cluster.slab.clone(),
        );
        let worker = AutoRagWorker::zero_egress(other);
        let (saved, slab) = (unrelated.clone(), cluster.slab.clone());
        BEFORE_LOCAL_PIN.set(Some(Box::new(move |token, raw| {
            let ptr = slab.put(raw).unwrap();
            *saved.lock() = Some((token, ptr, raw.to_vec()));
            assert_eq!(
                (
                    worker.recover_publications(1).unwrap(),
                    worker.recover_publications(1).unwrap()
                ),
                (1, 0)
            );
            assert_eq!(slab.cas_index().inspect_entry(ptr.content_id).unwrap().1, 1);
        })));
        assert!(
            AutoRagIndexer::new(engine, None, FastCdcParams::default())
                .index_object(req)
                .is_err()
        );
    }
    let (token, ptr, bytes) = unrelated.lock().take().expect("writer paused before pin");
    assert_eq!(
        cluster
            .slab
            .cas_index()
            .inspect_entry(ptr.content_id)
            .unwrap()
            .1,
        1
    );

    let dir = cluster.into_directory()?;
    let promoted = K4TableCluster::open_at(tag, Some(dir.path()), true)?;
    let engine = &promoted.primary_engines[2];
    let worker = AutoRagWorker::zero_egress(engine.clone());
    assert_eq!(worker.recover_publications(1)?, 0);
    assert_eq!(
        worker.get_index_record_for_generation(&policy.policy_id, 0, req.bucket, req.object_key)?,
        None
    );
    let pk = object_partition_key(req.bucket, req.object_key);
    assert!(
        batch::query_object_items(engine, &engine.get_table_schema_by_id(table)?, &pk)?.is_empty()
    );
    for store in [&promoted.primary_stores[2], &promoted.follower_stores[2]] {
        assert!(
            store
                .snapshot()?
                .scan_prefix(AUTO_RAG_PUBLICATION_PREFIX, None, 1)?
                .entries
                .is_empty()
        );
    }
    assert!(matches!(
        promoted.slab.acquire_local(token, &bytes),
        Err(Error::Conflict(_))
    ));
    assert_eq!(promoted.slab.get(&ptr)?.as_ref(), bytes.as_slice());
    assert_eq!(
        promoted
            .slab
            .cas_index()
            .inspect_entry(ptr.content_id)
            .unwrap()
            .1,
        1
    );
    promoted.slab.release(&ptr)?;
    assert_eq!(
        (
            slab_live_extent_count(&promoted.slab),
            promoted.slab.cas_index().live_bytes()
        ),
        (0, 0)
    );
    Ok(())
}
