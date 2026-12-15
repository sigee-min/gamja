//! End-to-end `crates/rdb` distributed MVCC SQL engine integration test suite.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use bytes::Bytes;
use contracts::{
    rdb::{RdbErrorCode, RdbIsolationLevel, RdbPort, RdbSessionContext, RdbValue},
    slab::{Codec, CompactReport, ContentId, ExtentPtr, SlabId, SlabPort},
    sqs::{
        AddPermissionReq, CancelMessageMoveTaskReq, CancelMessageMoveTaskResp,
        ChangeMessageVisibilityBatchReq, ChangeMessageVisibilityBatchResp,
        ChangeMessageVisibilityReq, CreateQueueReq, CreateQueueResp, DeleteMessageBatchReq,
        DeleteMessageBatchResp, DeleteMessageReq, DeleteQueueReq, GetQueueAttributesReq,
        GetQueueAttributesResp, GetQueueUrlReq, GetQueueUrlResp, ListDeadLetterSourceQueuesReq,
        ListDeadLetterSourceQueuesResp, ListMessageMoveTasksReq, ListMessageMoveTasksResp,
        ListQueueTagsReq, ListQueueTagsResp, ListQueuesReq, ListQueuesResp, PurgeQueueReq,
        QueueAuthzInfo, ReceiveMessageReq, ReceiveMessageResp, RemovePermissionReq,
        SendMessageBatchReq, SendMessageBatchResp, SendMessageReq, SendMessageResp,
        SetQueueAttributesReq, SqsError, SqsFuture, SqsPort, StartMessageMoveTaskReq,
        StartMessageMoveTaskResp, TagQueueReq, UntagQueueReq,
    },
    table::{
        EnsurePlatformTablesReply, EnsurePlatformTablesRequest, EnsuredPlatformTable,
        PlatformTableClient, PlatformTableEnsurePort, TableId, TableName, TablePort,
    },
};
use model::{Error, Result, cdc::Sketch};
use parking_lot::Mutex;
use rdb::{RdbConfig, RdbEngine, SingleStoreRouter};
use std::{collections::BTreeMap, io::Read, sync::Arc};
use table::engine::TableEngine;
use volume::{Limits, Store, device::Group};

struct LocalEnsure(Arc<TableEngine>);

impl PlatformTableEnsurePort for LocalEnsure {
    fn ensure_platform_tables(
        &self,
        req: &EnsurePlatformTablesRequest,
    ) -> Result<EnsurePlatformTablesReply> {
        let mut next_id = self
            .0
            .list_tables()?
            .iter()
            .map(|s| s.id.get())
            .max()
            .unwrap_or(0)
            + 1;
        let mut tables = Vec::with_capacity(req.tables.len());
        for spec in &req.tables {
            let name = TableName::parse(&spec.name)?;
            match self.0.get_table_schema_by_name(&name) {
                Ok(existing) => tables.push(EnsuredPlatformTable {
                    table_id: existing.id,
                    name: existing.name.clone(),
                    service: spec.service,
                    created: false,
                }),
                Err(Error::NotFound) => {
                    let id = TableId(next_id);
                    next_id += 1;
                    let schema = spec.to_table_schema(id, 1)?;
                    self.0.create_table(&schema)?;
                    tables.push(EnsuredPlatformTable {
                        table_id: id,
                        name: schema.name,
                        service: spec.service,
                        created: true,
                    });
                }
                Err(err) => return Err(err),
            }
        }
        Ok(EnsurePlatformTablesReply { tables })
    }
}

#[derive(Default)]
struct CountingSlab {
    pins: contracts::test_support::TestPins,
    chunks: Mutex<BTreeMap<u32, (Bytes, usize)>>,
    next_off: Mutex<u32>,
}

impl CountingSlab {
    fn live_refs(&self) -> usize {
        self.chunks.lock().values().map(|(_, refs)| *refs).sum()
    }
}

impl SlabPort for CountingSlab {
    contracts::test_slab_acquisitions!(release);
    fn put(&self, raw: &[u8]) -> Result<ExtentPtr> {
        let mut off_guard = self.next_off.lock();
        let off = *off_guard;
        *off_guard = off.saturating_add(raw.len() as u32 + 32);
        self.chunks
            .lock()
            .insert(off, (Bytes::copy_from_slice(raw), 1));
        Ok(ExtentPtr {
            content_id: ContentId::from_bytes(raw),
            slab_id: SlabId(1),
            byte_offset: off,
            stored_len: raw.len() as u32,
            raw_len: raw.len() as u32,
            codec: Codec::Raw,
            delta_base: None,
        })
    }
    fn put_batch(&self, chunks: &[(&[u8], Sketch)]) -> Result<Vec<ExtentPtr>> {
        chunks.iter().map(|(raw, _)| self.put(raw)).collect()
    }
    fn put_stream(&self, _input: &mut dyn Read) -> Result<Vec<ExtentPtr>> {
        Ok(Vec::new())
    }
    fn put_aligned(&self, raw: &[u8], _frame: usize) -> Result<Vec<ExtentPtr>> {
        Ok(vec![self.put(raw)?])
    }
    fn pin(&self, ptr: &ExtentPtr) -> Result<ExtentPtr> {
        if let Some((_, refs)) = self.chunks.lock().get_mut(&ptr.byte_offset) {
            *refs += 1;
        }
        Ok(*ptr)
    }
    fn get(&self, ptr: &ExtentPtr) -> Result<Bytes> {
        self.chunks
            .lock()
            .get(&ptr.byte_offset)
            .map(|(b, _)| b.clone())
            .ok_or(Error::NotFound)
    }
    fn get_batch(&self, ptrs: &[ExtentPtr]) -> Result<Vec<Bytes>> {
        ptrs.iter().map(|p| self.get(p)).collect()
    }
    fn release(&self, ptr: &ExtentPtr) -> Result<()> {
        let mut map = self.chunks.lock();
        if let Some((_, refs)) = map.get_mut(&ptr.byte_offset) {
            *refs = refs.saturating_sub(1);
            if *refs == 0 {
                map.remove(&ptr.byte_offset);
            }
        }
        Ok(())
    }
    fn compact(&self) -> Result<CompactReport> {
        Ok(CompactReport::default())
    }
}

#[derive(Default)]
struct RecordingSqs {
    sent: Mutex<Vec<SendMessageReq>>,
}

impl RecordingSqs {
    fn messages(&self) -> Vec<SendMessageReq> {
        self.sent.lock().clone()
    }
}

impl SqsPort for RecordingSqs {
    fn create_queue<'a>(&'a self, _: &'a CreateQueueReq) -> SqsFuture<'a, CreateQueueResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn delete_queue<'a>(&'a self, _: &'a DeleteQueueReq) -> SqsFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }
    fn get_queue_url<'a>(&'a self, req: &'a GetQueueUrlReq) -> SqsFuture<'a, GetQueueUrlResp> {
        Box::pin(async move {
            Ok(GetQueueUrlResp {
                queue_url: format!(
                    "https://sqs.us-east-1.gamja.local/{}/{}",
                    req.namespace, req.queue_name
                ),
            })
        })
    }
    fn get_queue_attributes<'a>(
        &'a self,
        _: &'a GetQueueAttributesReq,
    ) -> SqsFuture<'a, GetQueueAttributesResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn set_queue_attributes<'a>(&'a self, _: &'a SetQueueAttributesReq) -> SqsFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }
    fn list_queues<'a>(&'a self, _: &'a ListQueuesReq) -> SqsFuture<'a, ListQueuesResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn purge_queue<'a>(&'a self, _: &'a PurgeQueueReq) -> SqsFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }
    fn send_message<'a>(&'a self, req: &'a SendMessageReq) -> SqsFuture<'a, SendMessageResp> {
        Box::pin(async move {
            let mut guard = self.sent.lock();
            guard.push(req.clone());
            let id = format!("msg-{}", guard.len());
            Ok(SendMessageResp {
                message_id: id,
                md5_of_message_body: "00000000000000000000000000000000".into(),
                md5_of_message_attributes: None,
                md5_of_message_system_attributes: None,
                sequence_number: None,
            })
        })
    }
    fn send_message_batch<'a>(
        &'a self,
        _: &'a SendMessageBatchReq,
    ) -> SqsFuture<'a, SendMessageBatchResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn receive_message<'a>(
        &'a self,
        _: &'a ReceiveMessageReq,
    ) -> SqsFuture<'a, ReceiveMessageResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn delete_message<'a>(&'a self, _: &'a DeleteMessageReq) -> SqsFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }
    fn delete_message_batch<'a>(
        &'a self,
        _: &'a DeleteMessageBatchReq,
    ) -> SqsFuture<'a, DeleteMessageBatchResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn change_message_visibility<'a>(
        &'a self,
        _: &'a ChangeMessageVisibilityReq,
    ) -> SqsFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }
    fn change_message_visibility_batch<'a>(
        &'a self,
        _: &'a ChangeMessageVisibilityBatchReq,
    ) -> SqsFuture<'a, ChangeMessageVisibilityBatchResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn add_permission<'a>(&'a self, _: &'a AddPermissionReq) -> SqsFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }
    fn remove_permission<'a>(&'a self, _: &'a RemovePermissionReq) -> SqsFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }
    fn tag_queue<'a>(&'a self, _: &'a TagQueueReq) -> SqsFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }
    fn untag_queue<'a>(&'a self, _: &'a UntagQueueReq) -> SqsFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }
    fn list_queue_tags<'a>(&'a self, _: &'a ListQueueTagsReq) -> SqsFuture<'a, ListQueueTagsResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn list_dead_letter_source_queues<'a>(
        &'a self,
        _: &'a ListDeadLetterSourceQueuesReq,
    ) -> SqsFuture<'a, ListDeadLetterSourceQueuesResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn start_message_move_task<'a>(
        &'a self,
        _: &'a StartMessageMoveTaskReq,
    ) -> SqsFuture<'a, StartMessageMoveTaskResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn cancel_message_move_task<'a>(
        &'a self,
        _: &'a CancelMessageMoveTaskReq,
    ) -> SqsFuture<'a, CancelMessageMoveTaskResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn list_message_move_tasks<'a>(
        &'a self,
        _: &'a ListMessageMoveTasksReq,
    ) -> SqsFuture<'a, ListMessageMoveTasksResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn get_queue_authz_info<'a>(&'a self, _: &'a str) -> SqsFuture<'a, QueueAuthzInfo> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
}

struct TestHarness {
    _dir: tempfile::TempDir,
    store: Arc<Store>,
    slab: Arc<CountingSlab>,
    sqs: Arc<RecordingSqs>,
    engine: Arc<RdbEngine>,
}

fn new_harness() -> TestHarness {
    let dir = tempfile::tempdir().expect("tempdir");
    let img = dir.path().join("rdb-test.img");
    let group = Group::create_image(&img, 32 << 20).expect("image");
    let store = Arc::new(Store::new(group, Limits::default()).expect("store"));
    let slab = Arc::new(CountingSlab::default());
    let tbl_engine = Arc::new(TableEngine::new(
        Arc::clone(&store),
        Arc::clone(&slab) as Arc<dyn SlabPort>,
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    ));
    let ensure: Arc<dyn PlatformTableEnsurePort> = Arc::new(LocalEnsure(Arc::clone(&tbl_engine)));
    let table_port: Arc<dyn TablePort> = tbl_engine;
    let platform = PlatformTableClient::new(table_port, ensure);
    let sqs = Arc::new(RecordingSqs::default());
    let router = Arc::new(SingleStoreRouter::new(Arc::clone(&store)));
    let engine = RdbEngine::open(
        router,
        Arc::clone(&slab) as Arc<dyn SlabPort>,
        platform,
        Some(Arc::clone(&sqs) as Arc<dyn SqsPort>),
        RdbConfig::default(),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );
    TestHarness {
        _dir: dir,
        store,
        slab,
        sqs,
        engine,
    }
}

#[tokio::test]
async fn sql_ddl_dml_joins_aggregates_upsert_returning_jsonb_and_copy() {
    let h = new_harness();
    let s = RdbSessionContext::default();

    h.engine
        .execute_statement(
            &s,
            "CREATE TABLE users (
                id BIGSERIAL PRIMARY KEY,
                email TEXT UNIQUE NOT NULL,
                dept TEXT NOT NULL,
                salary INT4 CHECK (salary >= 0),
                meta JSONB
            )",
            &[],
        )
        .await
        .unwrap();

    h.engine
        .execute_statement(
            &s,
            "CREATE TABLE orders (
                id BIGSERIAL PRIMARY KEY,
                user_id BIGINT REFERENCES users(id),
                amount INT4 NOT NULL
            )",
            &[],
        )
        .await
        .unwrap();

    // INSERT + RETURNING + $N parameter binding
    let r = h
        .engine
        .execute_statement(
            &s,
            "INSERT INTO users (email, dept, salary, meta)
             VALUES ($1, 'eng', 120, '{\"tier\":\"gold\",\"tags\":[\"rust\",\"db\"]}'::jsonb),
                    ('bob@x.io', 'eng', 100, '{\"tier\":\"silver\"}'::jsonb),
                    ('carol@x.io', 'sales', 90, NULL)
             RETURNING id, email",
            &[RdbValue::Text("alice@x.io".into())],
        )
        .await
        .unwrap();
    assert_eq!(r.rows.len(), 3);
    assert_eq!(r.rows[0].values[0], RdbValue::Int8(1));
    assert_eq!(r.rows[0].values[1], RdbValue::Text("alice@x.io".into()));

    // UNIQUE violation -> SQLSTATE 23505
    let dup = h
        .engine
        .execute_statement(
            &s,
            "INSERT INTO users (email, dept, salary) VALUES ('alice@x.io', 'eng', 130)",
            &[],
        )
        .await
        .unwrap_err();
    assert_eq!(dup.code, RdbErrorCode::UniqueViolation);
    assert_eq!(dup.sqlstate(), "23505");

    // CHECK violation -> SQLSTATE 23514
    let chk = h
        .engine
        .execute_statement(
            &s,
            "INSERT INTO users (email, dept, salary) VALUES ('neg@x.io', 'eng', -5)",
            &[],
        )
        .await
        .unwrap_err();
    assert_eq!(chk.code, RdbErrorCode::CheckViolation);

    // FOREIGN KEY violation -> SQLSTATE 23503
    let fk = h
        .engine
        .execute_statement(
            &s,
            "INSERT INTO orders (user_id, amount) VALUES (999, 50)",
            &[],
        )
        .await
        .unwrap_err();
    assert_eq!(fk.code, RdbErrorCode::ForeignKeyViolation);

    // ON CONFLICT DO UPDATE + RETURNING
    let ups = h
        .engine
        .execute_statement(
            &s,
            "INSERT INTO users (email, dept, salary) VALUES ('alice@x.io', 'eng', 150)
             ON CONFLICT (email) DO UPDATE SET salary = EXCLUDED.salary
             RETURNING id, salary",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(ups.rows[0].values[1], RdbValue::Int4(150));

    // JSONB -> / ->> + CTE (WITH) + CASE WHEN + COALESCE
    let j = h
        .engine
        .execute_statement(
            &s,
            "WITH top_eng AS (SELECT email, meta->>'tier' AS tier, COALESCE(salary, 0) AS sal FROM users WHERE dept = 'eng')
             SELECT email, tier, CASE WHEN sal >= 140 THEN 'senior' ELSE 'mid' END AS lvl
             FROM top_eng ORDER BY sal DESC",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(j.rows.len(), 2);
    assert_eq!(j.rows[0].values[1], RdbValue::Text("gold".into()));
    assert_eq!(j.rows[0].values[2], RdbValue::Text("senior".into()));

    // JOIN + GROUP BY + HAVING + aggregates
    h.engine
        .execute_statement(
            &s,
            "INSERT INTO orders (user_id, amount) VALUES (1, 40), (1, 60), (2, 25)",
            &[],
        )
        .await
        .unwrap();
    let agg = h
        .engine
        .execute_statement(
            &s,
            "SELECT u.dept, COUNT(*) AS cnt, SUM(o.amount) AS total
             FROM users u INNER JOIN orders o ON u.id = o.user_id
             GROUP BY u.dept HAVING SUM(o.amount) > 50",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(agg.rows.len(), 1);
    assert_eq!(agg.rows[0].values[0], RdbValue::Text("eng".into()));
    assert_eq!(agg.rows[0].values[1], RdbValue::Int8(3));
    assert_eq!(agg.rows[0].values[2], RdbValue::Int8(125));

    // COPY IN & COPY OUT
    let copy_res = h
        .engine
        .copy_in(
            &s,
            "COPY orders (user_id, amount) FROM STDIN WITH (FORMAT csv)",
            b"3,77\n2,33\n",
        )
        .await
        .unwrap();
    assert_eq!(copy_res.rows_affected, 2);
    let exported = h
        .engine
        .copy_out(
            &s,
            "COPY orders (user_id, amount) TO STDOUT WITH (FORMAT csv)",
        )
        .await
        .unwrap();
    assert_eq!(exported.rows_exported, 5);
}

#[tokio::test]
async fn slab_toast_offloads_large_columns_and_releases_on_update_and_delete() {
    let h = new_harness();
    let s = RdbSessionContext::default();
    h.engine
        .execute_statement(
            &s,
            "CREATE TABLE blobs (id INT4 PRIMARY KEY, body TEXT)",
            &[],
        )
        .await
        .unwrap();

    let big1 = "X".repeat(12_000);
    let big2 = "Y".repeat(10_000);
    h.engine
        .execute_statement(
            &s,
            "INSERT INTO blobs (id, body) VALUES (1, $1)",
            &[RdbValue::Text(big1.clone())],
        )
        .await
        .unwrap();
    assert_eq!(h.slab.live_refs(), 1);

    let sel = h
        .engine
        .execute_statement(&s, "SELECT body FROM blobs WHERE id = 1", &[])
        .await
        .unwrap();
    assert_eq!(sel.rows[0].values[0], RdbValue::Text(big1));

    // UPDATE releases old TOAST extent and allocates new one -> still 1 live ref!
    h.engine
        .execute_statement(
            &s,
            "UPDATE blobs SET body = $1 WHERE id = 1",
            &[RdbValue::Text(big2.clone())],
        )
        .await
        .unwrap();
    assert_eq!(h.slab.live_refs(), 1);
    let sel2 = h
        .engine
        .execute_statement(&s, "SELECT body FROM blobs WHERE id = 1", &[])
        .await
        .unwrap();
    assert_eq!(sel2.rows[0].values[0], RdbValue::Text(big2));

    // DELETE cleanly releases TOAST ref -> 0 live refs!
    h.engine
        .execute_statement(&s, "DELETE FROM blobs WHERE id = 1", &[])
        .await
        .unwrap();
    assert_eq!(h.slab.live_refs(), 0);
}

#[tokio::test]
async fn interactive_mvcc_savepoint_for_update_and_ssi_40001_conflicts() {
    let h = new_harness();
    let base = RdbSessionContext::default();
    h.engine
        .execute_statement(
            &base,
            "CREATE TABLE accounts (id INT4 PRIMARY KEY, bal INT4 NOT NULL)",
            &[],
        )
        .await
        .unwrap();
    h.engine
        .execute_statement(
            &base,
            "INSERT INTO accounts (id, bal) VALUES (1, 100), (2, 100)",
            &[],
        )
        .await
        .unwrap();

    // 1. BEGIN + SAVEPOINT + ROLLBACK TO SAVEPOINT + COMMIT
    let tx = h
        .engine
        .begin_tx(&base, RdbIsolationLevel::RepeatableRead, false)
        .await
        .unwrap();
    let mut s1 = base.clone();
    s1.tx_id = Some(tx.tx_id);
    s1.isolation = RdbIsolationLevel::RepeatableRead;
    h.engine
        .execute_statement(&s1, "UPDATE accounts SET bal = 200 WHERE id = 1", &[])
        .await
        .unwrap();
    h.engine
        .execute_statement(&s1, "SAVEPOINT sp1", &[])
        .await
        .unwrap();
    h.engine
        .execute_statement(&s1, "UPDATE accounts SET bal = 999 WHERE id = 2", &[])
        .await
        .unwrap();
    h.engine
        .execute_statement(&s1, "ROLLBACK TO SAVEPOINT sp1", &[])
        .await
        .unwrap();
    h.engine.commit_tx(&s1, tx.tx_id).await.unwrap();

    let after = h
        .engine
        .execute_statement(&base, "SELECT id, bal FROM accounts ORDER BY id", &[])
        .await
        .unwrap();
    assert_eq!(after.rows[0].values[1], RdbValue::Int4(200));
    assert_eq!(after.rows[1].values[1], RdbValue::Int4(100));

    // 2. SELECT ... FOR UPDATE row lock conflict -> SQLSTATE 40001
    let t_lock1 = h
        .engine
        .begin_tx(&base, RdbIsolationLevel::ReadCommitted, false)
        .await
        .unwrap();
    let t_lock2 = h
        .engine
        .begin_tx(&base, RdbIsolationLevel::ReadCommitted, false)
        .await
        .unwrap();
    let mut sl1 = base.clone();
    sl1.tx_id = Some(t_lock1.tx_id);
    let mut sl2 = base.clone();
    sl2.tx_id = Some(t_lock2.tx_id);
    h.engine
        .execute_statement(&sl1, "SELECT * FROM accounts WHERE id = 1 FOR UPDATE", &[])
        .await
        .unwrap();
    let lock_err = h
        .engine
        .execute_statement(&sl2, "SELECT * FROM accounts WHERE id = 1 FOR UPDATE", &[])
        .await
        .unwrap_err();
    assert_eq!(lock_err.code, RdbErrorCode::SerializationFailure);
    assert_eq!(lock_err.sqlstate(), "40001");
    h.engine.rollback_tx(&sl1, t_lock1.tx_id).await.unwrap();
    h.engine.rollback_tx(&sl2, t_lock2.tx_id).await.unwrap();

    // 3. Serializable Snapshot Isolation (SSI) write-skew conflict -> SQLSTATE 40001
    let ssi1 = h
        .engine
        .begin_tx(&base, RdbIsolationLevel::Serializable, false)
        .await
        .unwrap();
    let ssi2 = h
        .engine
        .begin_tx(&base, RdbIsolationLevel::Serializable, false)
        .await
        .unwrap();
    let mut sx1 = base.clone();
    sx1.tx_id = Some(ssi1.tx_id);
    sx1.isolation = RdbIsolationLevel::Serializable;
    let mut sx2 = base.clone();
    sx2.tx_id = Some(ssi2.tx_id);
    sx2.isolation = RdbIsolationLevel::Serializable;

    // Both read the table and update disjoint rows -> classic SSI write-skew!
    h.engine
        .execute_statement(&sx1, "SELECT SUM(bal) FROM accounts", &[])
        .await
        .unwrap();
    h.engine
        .execute_statement(&sx2, "SELECT SUM(bal) FROM accounts", &[])
        .await
        .unwrap();
    h.engine
        .execute_statement(&sx1, "UPDATE accounts SET bal = 0 WHERE id = 1", &[])
        .await
        .unwrap();
    h.engine
        .execute_statement(&sx2, "UPDATE accounts SET bal = 0 WHERE id = 2", &[])
        .await
        .unwrap();
    h.engine.commit_tx(&sx1, ssi1.tx_id).await.unwrap();
    let skew_err = h.engine.commit_tx(&sx2, ssi2.tx_id).await.unwrap_err();
    assert_eq!(skew_err.code, RdbErrorCode::SerializationFailure);
    assert_eq!(skew_err.sqlstate(), "40001");
}

#[tokio::test]
async fn pgvector_hnsw_and_spfresh_indexes_and_distance_operators() {
    let h = new_harness();
    let s = RdbSessionContext::default();

    h.engine
        .execute_statement(&s, "CREATE EXTENSION IF NOT EXISTS vector", &[])
        .await
        .unwrap();
    h.engine
        .execute_statement(
            &s,
            "CREATE TABLE embeddings (id INT4 PRIMARY KEY, label TEXT, emb vector(3))",
            &[],
        )
        .await
        .unwrap();
    h.engine
        .execute_statement(
            &s,
            "INSERT INTO embeddings (id, label, emb) VALUES
             (1, 'east', '[1.0, 0.0, 0.0]'::vector(3)),
             (2, 'north', '[0.0, 1.0, 0.0]'::vector(3)),
             (3, 'near-east', '[0.9, 0.1, 0.0]'::vector(3))",
            &[],
        )
        .await
        .unwrap();

    // HNSW index over L2
    h.engine
        .execute_statement(
            &s,
            "CREATE INDEX idx_emb_hnsw ON embeddings USING hnsw (emb vector_l2_ops)",
            &[],
        )
        .await
        .unwrap();
    let top2 = h
        .engine
        .execute_statement(
            &s,
            "SELECT id, label, emb <-> $1 AS l2, emb <=> $1 AS cos, emb <#> $1 AS ip
             FROM embeddings ORDER BY emb <-> $1 LIMIT 2",
            &[RdbValue::Vector(vec![1.0, 0.0, 0.0])],
        )
        .await
        .unwrap();
    assert_eq!(top2.rows.len(), 2);
    assert_eq!(top2.rows[0].values[0], RdbValue::Int4(1));
    assert_eq!(top2.rows[1].values[0], RdbValue::Int4(3));

    // SPFresh index over cosine
    h.engine
        .execute_statement(
            &s,
            "CREATE INDEX idx_emb_spfresh ON embeddings USING spfresh (emb vector_cosine_ops)",
            &[],
        )
        .await
        .unwrap();
    let cos_top = h
        .engine
        .execute_statement(
            &s,
            "SELECT id FROM embeddings ORDER BY emb <=> '[0.0, 1.0, 0.0]'::vector(3) LIMIT 1",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(cos_top.rows[0].values[0], RdbValue::Int4(2));
}

#[tokio::test]
async fn aws_sqs_transactional_outbox_delivers_on_commit_and_drops_on_rollback() {
    let h = new_harness();
    let s = RdbSessionContext::default();
    h.engine
        .execute_statement(&s, "CREATE EXTENSION IF NOT EXISTS aws_commons", &[])
        .await
        .unwrap();
    h.engine
        .execute_statement(&s, "CREATE EXTENSION IF NOT EXISTS aws_sqs", &[])
        .await
        .unwrap();

    // 1. Rolled-back transaction MUST drop staged SQS outbox messages.
    let tx_rb = h
        .engine
        .begin_tx(&s, RdbIsolationLevel::ReadCommitted, false)
        .await
        .unwrap();
    let mut s_rb = s.clone();
    s_rb.tx_id = Some(tx_rb.tx_id);
    h.engine
        .execute_statement(
            &s_rb,
            "SELECT aws_sqs.send_message(aws_commons.create_sqs_queue_arn('orders-q'), 'dropped-body')",
            &[],
        )
        .await
        .unwrap();
    assert!(h.sqs.messages().is_empty());
    h.engine.rollback_tx(&s_rb, tx_rb.tx_id).await.unwrap();
    assert!(h.sqs.messages().is_empty());

    // 2. Committed transaction delivers staged outbox atomically on COMMIT.
    let tx_ok = h
        .engine
        .begin_tx(&s, RdbIsolationLevel::ReadCommitted, false)
        .await
        .unwrap();
    let mut s_ok = s.clone();
    s_ok.tx_id = Some(tx_ok.tx_id);
    h.engine
        .execute_statement(
            &s_ok,
            "SELECT aws_sqs.send_message(aws_commons.create_sqs_queue_arn('orders-q'), 'committed-body', 'grp-1', 'dedup-1')",
            &[],
        )
        .await
        .unwrap();
    assert!(
        h.sqs.messages().is_empty(),
        "must not deliver before COMMIT"
    );
    h.engine.commit_tx(&s_ok, tx_ok.tx_id).await.unwrap();
    let sent = h.sqs.messages();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].message_body, "committed-body");
    assert_eq!(sent[0].message_group_id.as_deref(), Some("grp-1"));
    assert_eq!(sent[0].message_deduplication_id.as_deref(), Some("dedup-1"));
}

#[tokio::test]
async fn aws_sqs_outbox_rejects_malformed_queue_arns_via_canonical_validator() {
    let h = new_harness();
    let mut s = RdbSessionContext::default();
    h.engine
        .execute_statement(&s, "CREATE DATABASE ob_arn_test", &[])
        .await
        .unwrap();
    s.database = "ob_arn_test".into();

    let invalid_arns = [
        "arn:evil:sqs:us-east-1:000000000000:orders",
        "arn:aws:sqs::000000000000:orders",
        "arn:aws:sqs:us-east-1::orders",
        "arn:aws:sqs:us-east-1:000000000000:bad/queue",
    ];
    for bad_arn in invalid_arns {
        let sql = format!("SELECT aws_sqs.send_message('{bad_arn}', 'payload')");
        let err = h
            .engine
            .execute_statement(&s, &sql, &[])
            .await
            .expect_err(&format!("expected malformed ARN {bad_arn} to be rejected"));
        assert_eq!(
            err.sqlstate(),
            "22P02",
            "unexpected error for {bad_arn}: {err}"
        );
    }
    assert!(h.sqs.messages().is_empty());

    // Explicit transaction: malformed ARN must fail before staging so COMMIT never persists an
    // undeliverable outbox record.
    h.engine
        .execute_statement(&s, "CREATE TABLE ob_tx_tbl (id INT4 PRIMARY KEY)", &[])
        .await
        .unwrap();
    let tx_id = h
        .engine
        .begin_tx(&s, RdbIsolationLevel::ReadCommitted, false)
        .await
        .unwrap()
        .tx_id;
    let mut stx = s.clone();
    stx.tx_id = Some(tx_id);
    h.engine
        .execute_statement(&stx, "INSERT INTO ob_tx_tbl (id) VALUES (1)", &[])
        .await
        .unwrap();
    for bad_arn in invalid_arns {
        let sql = format!("SELECT aws_sqs.send_message('{bad_arn}', 'tx-payload')");
        let err = h
            .engine
            .execute_statement(&stx, &sql, &[])
            .await
            .expect_err(&format!(
                "expected malformed ARN {bad_arn} to be rejected before staging in explicit tx"
            ));
        assert_eq!(err.sqlstate(), "22P02");
    }
    h.engine.commit_tx(&stx, tx_id).await.unwrap();
    assert!(
        rdb::mvcc::list_persisted_outbox(&h.store)
            .unwrap()
            .is_empty(),
        "malformed ARNs must never be persisted into the durable outbox"
    );
    assert!(h.sqs.messages().is_empty());

    // Recovery/replay safety: a pre-existing persisted outbox record accepted by the previous
    // loose parser (e.g. empty region) is purged during drain without blocking valid records.
    let legacy_key = rdb::mvcc::outbox::encode_outbox_key(9001, 1, 0);
    let legacy_val = rdb::mvcc::outbox::encode_outbox_record(&contracts::rdb::RdbOutboxMessage {
        queue_url_or_arn: "arn:aws:sqs::000000000000:legacy-q".into(),
        body: "legacy-undeliverable".into(),
        message_group_id: None,
        message_deduplication_id: None,
    })
    .unwrap();
    let valid_key = rdb::mvcc::outbox::encode_outbox_key(9002, 2, 0);
    let valid_val = rdb::mvcc::outbox::encode_outbox_record(&contracts::rdb::RdbOutboxMessage {
        queue_url_or_arn: "arn:aws:sqs:us-east-1:000000000000:orders-q".into(),
        body: "valid-after-legacy".into(),
        message_group_id: None,
        message_deduplication_id: None,
    })
    .unwrap();
    h.store
        .commit_kv_ops(
            &[
                volume::KvOp::Put(&legacy_key, &legacy_val),
                volume::KvOp::Put(&valid_key, &valid_val),
            ],
            volume::DEFAULT_KV_COMMIT_TIMEOUT,
        )
        .unwrap();

    let drained = h.engine.drain_pending_outbox().await.unwrap();
    assert_eq!(drained, 1, "only the valid outbox record must be delivered");
    let sent = h.sqs.messages();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].message_body, "valid-after-legacy");
    assert!(
        rdb::mvcc::list_persisted_outbox(&h.store)
            .unwrap()
            .is_empty(),
        "drain must leave zero residual outbox keys after purging permanently invalid legacy ARN"
    );
}

#[tokio::test]
async fn zero_copy_cow_sql_branching_time_travel_pg_catalog_and_rds_iam_roles() {
    let h = new_harness();
    let mut prod = RdbSessionContext::default();
    h.engine
        .execute_statement(&prod, "CREATE DATABASE prod", &[])
        .await
        .unwrap();
    prod.database = "prod".into();
    h.engine
        .execute_statement(
            &prod,
            "CREATE TABLE items (id INT4 PRIMARY KEY, name TEXT)",
            &[],
        )
        .await
        .unwrap();
    h.engine
        .execute_statement(
            &prod,
            "INSERT INTO items (id, name) VALUES (1, 'v1-original')",
            &[],
        )
        .await
        .unwrap();
    let gen_v1 = h.engine.pin_time_travel("rdb/pin_v1").unwrap();
    assert_eq!(gen_v1, h.engine.current_commit_seq());

    // Update prod to v2
    h.engine
        .execute_statement(
            &prod,
            "UPDATE items SET name = 'v2-updated' WHERE id = 1",
            &[],
        )
        .await
        .unwrap();

    // AS OF SYSTEM TIME <gen_v1> reads v1-original!
    let hist = h
        .engine
        .execute_statement(
            &prod,
            &format!("SELECT name FROM items AS OF SYSTEM TIME {gen_v1} WHERE id = 1"),
            &[],
        )
        .await
        .unwrap();
    assert_eq!(hist.rows[0].values[0], RdbValue::Text("v1-original".into()));

    // 0ms COW branch: CREATE DATABASE pr_123 TEMPLATE prod
    h.engine
        .execute_statement(&prod, "CREATE DATABASE pr_123 TEMPLATE prod", &[])
        .await
        .unwrap();
    let mut branch_sess = prod.clone();
    branch_sess.database = "pr_123".into();

    // Branch sees prod's v2 row immediately (0ms, zero row copy)
    let b_read = h
        .engine
        .execute_statement(&branch_sess, "SELECT name FROM items WHERE id = 1", &[])
        .await
        .unwrap();
    assert_eq!(
        b_read.rows[0].values[0],
        RdbValue::Text("v2-updated".into())
    );

    // Mutate branch -> prod stays completely isolated!
    h.engine
        .execute_statement(
            &branch_sess,
            "UPDATE items SET name = 'branch-only' WHERE id = 1",
            &[],
        )
        .await
        .unwrap();
    h.engine
        .execute_statement(
            &branch_sess,
            "INSERT INTO items (id, name) VALUES (2, 'branch-extra')",
            &[],
        )
        .await
        .unwrap();

    let prod_check = h
        .engine
        .execute_statement(&prod, "SELECT id, name FROM items ORDER BY id", &[])
        .await
        .unwrap();
    assert_eq!(prod_check.rows.len(), 1);
    assert_eq!(
        prod_check.rows[0].values[1],
        RdbValue::Text("v2-updated".into())
    );

    let branch_check = h
        .engine
        .execute_statement(&branch_sess, "SELECT id, name FROM items ORDER BY id", &[])
        .await
        .unwrap();
    assert_eq!(branch_check.rows.len(), 2);
    assert_eq!(
        branch_check.rows[0].values[1],
        RdbValue::Text("branch-only".into())
    );

    // pg_catalog & information_schema introspection
    let info_tbls = h
        .engine
        .execute_statement(
            &prod,
            "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(info_tbls.rows.len(), 1);
    assert_eq!(info_tbls.rows[0].values[0], RdbValue::Text("items".into()));

    let pg_cls = h
        .engine
        .execute_statement(
            &prod,
            "SELECT relname FROM pg_catalog.pg_class WHERE relkind = 'r'",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(pg_cls.rows[0].values[0], RdbValue::Text("items".into()));

    // Role SCRAM-SHA-256 + GRANT rds_iam metadata
    h.engine
        .execute_statement(
            &prod,
            "CREATE ROLE app_user WITH LOGIN PASSWORD 'super-secret'",
            &[],
        )
        .await
        .unwrap();
    h.engine
        .execute_statement(&prod, "GRANT rds_iam TO app_user", &[])
        .await
        .unwrap();
    let auth_info = h
        .engine
        .get_role_auth_info("default", "app_user")
        .await
        .unwrap();
    assert!(auth_info.can_login);
    assert!(auth_info.has_rds_iam);
    assert!(
        auth_info
            .scram_verifier
            .as_deref()
            .is_some_and(|v| v.starts_with("SCRAM-SHA-256$4096:"))
    );
}

#[tokio::test]
async fn pgvector_indexes_survive_full_engine_reopen_with_zero_leaked_slab_extents() {
    let dir = tempfile::tempdir().expect("tempdir");
    let img = dir.path().join("rdb-vec-restart.img");
    let slab = Arc::new(CountingSlab::default());
    let sqs = Arc::new(RecordingSqs::default());

    let open_engine = |create: bool| -> Arc<RdbEngine> {
        let group = if create {
            Group::create_image(&img, 32 << 20).expect("create image")
        } else {
            Group::open(std::slice::from_ref(&img)).expect("reopen image")
        };
        let store = Arc::new(Store::new(group, Limits::default()).expect("store"));
        let tbl_engine = Arc::new(TableEngine::new(
            Arc::clone(&store),
            Arc::clone(&slab) as Arc<dyn SlabPort>,
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        ));
        let ensure: Arc<dyn PlatformTableEnsurePort> =
            Arc::new(LocalEnsure(Arc::clone(&tbl_engine)));
        let table_port: Arc<dyn TablePort> = tbl_engine;
        let platform = PlatformTableClient::new(table_port, ensure);
        let router = Arc::new(SingleStoreRouter::new(Arc::clone(&store)));
        RdbEngine::open(
            router,
            Arc::clone(&slab) as Arc<dyn SlabPort>,
            platform,
            Some(Arc::clone(&sqs) as Arc<dyn SqsPort>),
            RdbConfig::default(),
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        )
    };

    let s = RdbSessionContext::default();
    let (db_id, hnsw_oid, spfresh_oid) = {
        let eng = open_engine(true);
        eng.execute_statement(&s, "CREATE EXTENSION IF NOT EXISTS vector", &[])
            .await
            .unwrap();
        eng.execute_statement(
            &s,
            "CREATE TABLE items (id INT4 PRIMARY KEY, emb vector(3))",
            &[],
        )
        .await
        .unwrap();
        eng.execute_statement(
            &s,
            "INSERT INTO items (id, emb) VALUES
             (1, '[1.0, 0.0, 0.0]'::vector(3)),
             (2, '[0.0, 1.0, 0.0]'::vector(3))",
            &[],
        )
        .await
        .unwrap();
        eng.execute_statement(
            &s,
            "CREATE INDEX idx_items_hnsw ON items USING hnsw (emb vector_l2_ops)",
            &[],
        )
        .await
        .unwrap();
        eng.execute_statement(
            &s,
            "CREATE INDEX idx_items_spfresh ON items USING spfresh (emb vector_cosine_ops)",
            &[],
        )
        .await
        .unwrap();
        // Exactly 2 SlabFabric extents (1 per vector index directory).
        assert_eq!(slab.live_refs(), 2);

        // Incremental INSERT, UPDATE, and DELETE must swap extents cleanly with 0 leaks.
        eng.execute_statement(
            &s,
            "INSERT INTO items (id, emb) VALUES (3, '[0.9, 0.1, 0.0]'::vector(3)), (4, '[0.0, 0.0, 1.0]'::vector(3))",
            &[],
        )
        .await
        .unwrap();
        eng.execute_statement(
            &s,
            "UPDATE items SET emb = '[0.95, 0.05, 0.0]'::vector(3) WHERE id = 3",
            &[],
        )
        .await
        .unwrap();
        eng.execute_statement(&s, "DELETE FROM items WHERE id = 4", &[])
            .await
            .unwrap();
        assert_eq!(slab.live_refs(), 2);

        let db = eng
            .catalog()
            .require_database(&s.cluster, &s.database)
            .unwrap();
        let ixs = eng.catalog().list_indexes(db.db_id).unwrap();
        let hnsw = ixs.iter().find(|i| i.name == "idx_items_hnsw").unwrap();
        let spfresh = ixs.iter().find(|i| i.name == "idx_items_spfresh").unwrap();
        (db.db_id, hnsw.index_oid, spfresh.index_oid)
    };

    // Full restart: brand-new Store, TableEngine, and RdbEngine hydrate both vector indexes
    // automatically on first vector query from shard KV + SlabFabric (zero fallback to full scan).
    {
        let reopened = open_engine(false);
        assert!(!reopened.vector_indexes().is_loaded((db_id, hnsw_oid)));
        assert!(!reopened.vector_indexes().is_loaded((db_id, spfresh_oid)));
        assert_eq!(slab.live_refs(), 2);

        let top_l2 = reopened
            .execute_statement(
                &s,
                "SELECT id FROM items ORDER BY emb <-> '[1.0, 0.0, 0.0]'::vector(3) LIMIT 2",
                &[],
            )
            .await
            .unwrap();
        assert!(
            reopened.vector_indexes().is_loaded((db_id, hnsw_oid)),
            "HNSW index must hydrate automatically from durable shard KV + SlabFabric on query"
        );
        assert_eq!(top_l2.rows.len(), 2);
        assert_eq!(top_l2.rows[0].values[0], RdbValue::Int4(1));
        assert_eq!(top_l2.rows[1].values[0], RdbValue::Int4(3));

        let top_cos = reopened
            .execute_statement(
                &s,
                "SELECT id FROM items ORDER BY emb <=> '[0.0, 1.0, 0.0]'::vector(3) LIMIT 1",
                &[],
            )
            .await
            .unwrap();
        assert!(
            reopened.vector_indexes().is_loaded((db_id, spfresh_oid)),
            "SPFresh index must hydrate automatically from durable shard KV + SlabFabric on query"
        );
        assert_eq!(top_cos.rows[0].values[0], RdbValue::Int4(2));

        // DROP INDEX releases its SlabFabric extent immediately (1 remaining).
        reopened
            .execute_statement(&s, "DROP INDEX idx_items_hnsw", &[])
            .await
            .unwrap();
        assert!(!reopened.vector_indexes().is_loaded((db_id, hnsw_oid)));
        assert_eq!(slab.live_refs(), 1);
    }

    // Reopen again, verify explicit hydrate_vector_indexes() warms remaining SPFresh index,
    // and DROP TABLE reclaims all remaining SlabFabric extents to 0.
    {
        let reopened2 = open_engine(false);
        assert_eq!(reopened2.hydrate_vector_indexes(&s.cluster).unwrap(), 1);
        assert!(!reopened2.vector_indexes().is_loaded((db_id, hnsw_oid)));
        assert!(reopened2.vector_indexes().is_loaded((db_id, spfresh_oid)));
        assert_eq!(slab.live_refs(), 1);

        reopened2
            .execute_statement(&s, "DROP TABLE items", &[])
            .await
            .unwrap();
        assert!(!reopened2.vector_indexes().is_loaded((db_id, spfresh_oid)));
        assert_eq!(
            slab.live_refs(),
            0,
            "zero SlabFabric extents may leak after DROP INDEX / DROP TABLE"
        );
    }
}

struct MultiShardRouter {
    stores: Vec<Arc<Store>>,
}

impl rdb::RdbStoreRouter for MultiShardRouter {
    fn store_for_shard(&self, shard_key: &[u8]) -> Result<Arc<Store>> {
        let mut h: usize = 0;
        for &b in shard_key {
            h = h.wrapping_mul(31).wrapping_add(usize::from(b));
        }
        Ok(Arc::clone(&self.stores[h % self.stores.len()]))
    }

    fn all_stores(&self) -> Vec<Arc<Store>> {
        self.stores.clone()
    }
}

struct AtomicTestClock(std::sync::atomic::AtomicU64);

impl AtomicTestClock {
    fn new(ms: u64) -> Self {
        Self(std::sync::atomic::AtomicU64::new(ms))
    }

    fn advance(&self, delta_ms: u64) {
        self.0
            .fetch_add(delta_ms, std::sync::atomic::Ordering::AcqRel);
    }
}

impl model::time::Clock for AtomicTestClock {
    fn now_ms(&self) -> u64 {
        self.0.load(std::sync::atomic::Ordering::Acquire)
    }
}

struct ToggleSqs {
    fail_sends: std::sync::atomic::AtomicBool,
    sent: Mutex<Vec<SendMessageReq>>,
}

impl ToggleSqs {
    fn new(fail_initially: bool) -> Self {
        Self {
            fail_sends: std::sync::atomic::AtomicBool::new(fail_initially),
            sent: Mutex::new(Vec::new()),
        }
    }

    fn set_fail(&self, fail: bool) {
        self.fail_sends
            .store(fail, std::sync::atomic::Ordering::Release);
    }

    fn messages(&self) -> Vec<SendMessageReq> {
        self.sent.lock().clone()
    }
}

impl SqsPort for ToggleSqs {
    fn create_queue<'a>(&'a self, _: &'a CreateQueueReq) -> SqsFuture<'a, CreateQueueResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn get_queue_url<'a>(&'a self, req: &'a GetQueueUrlReq) -> SqsFuture<'a, GetQueueUrlResp> {
        let url = format!("http://127.0.0.1:9324/{}/{}", req.namespace, req.queue_name);
        Box::pin(async move { Ok(GetQueueUrlResp { queue_url: url }) })
    }
    fn delete_queue<'a>(&'a self, _: &'a DeleteQueueReq) -> SqsFuture<'a, ()> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn list_queues<'a>(&'a self, _: &'a ListQueuesReq) -> SqsFuture<'a, ListQueuesResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn get_queue_attributes<'a>(
        &'a self,
        _: &'a GetQueueAttributesReq,
    ) -> SqsFuture<'a, GetQueueAttributesResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn set_queue_attributes<'a>(&'a self, _: &'a SetQueueAttributesReq) -> SqsFuture<'a, ()> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn purge_queue<'a>(&'a self, _: &'a PurgeQueueReq) -> SqsFuture<'a, ()> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn send_message<'a>(&'a self, req: &'a SendMessageReq) -> SqsFuture<'a, SendMessageResp> {
        if self.fail_sends.load(std::sync::atomic::Ordering::Acquire) {
            return Box::pin(async { Err(SqsError::internal("simulated SQS outage")) });
        }
        let cloned = req.clone();
        self.sent.lock().push(cloned);
        Box::pin(async {
            Ok(SendMessageResp {
                message_id: "msg-recovered".into(),
                md5_of_message_body: "0".repeat(32),
                md5_of_message_attributes: None,
                md5_of_message_system_attributes: None,
                sequence_number: None,
            })
        })
    }
    fn send_message_batch<'a>(
        &'a self,
        _: &'a SendMessageBatchReq,
    ) -> SqsFuture<'a, SendMessageBatchResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn receive_message<'a>(
        &'a self,
        _: &'a ReceiveMessageReq,
    ) -> SqsFuture<'a, ReceiveMessageResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn delete_message<'a>(&'a self, _: &'a DeleteMessageReq) -> SqsFuture<'a, ()> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn delete_message_batch<'a>(
        &'a self,
        _: &'a DeleteMessageBatchReq,
    ) -> SqsFuture<'a, DeleteMessageBatchResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn change_message_visibility<'a>(
        &'a self,
        _: &'a ChangeMessageVisibilityReq,
    ) -> SqsFuture<'a, ()> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn change_message_visibility_batch<'a>(
        &'a self,
        _: &'a ChangeMessageVisibilityBatchReq,
    ) -> SqsFuture<'a, ChangeMessageVisibilityBatchResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn list_dead_letter_source_queues<'a>(
        &'a self,
        _: &'a ListDeadLetterSourceQueuesReq,
    ) -> SqsFuture<'a, ListDeadLetterSourceQueuesResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn tag_queue<'a>(&'a self, _: &'a TagQueueReq) -> SqsFuture<'a, ()> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn untag_queue<'a>(&'a self, _: &'a UntagQueueReq) -> SqsFuture<'a, ()> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn list_queue_tags<'a>(&'a self, _: &'a ListQueueTagsReq) -> SqsFuture<'a, ListQueueTagsResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn add_permission<'a>(&'a self, _: &'a AddPermissionReq) -> SqsFuture<'a, ()> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn remove_permission<'a>(&'a self, _: &'a RemovePermissionReq) -> SqsFuture<'a, ()> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn start_message_move_task<'a>(
        &'a self,
        _: &'a StartMessageMoveTaskReq,
    ) -> SqsFuture<'a, StartMessageMoveTaskResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn cancel_message_move_task<'a>(
        &'a self,
        _: &'a CancelMessageMoveTaskReq,
    ) -> SqsFuture<'a, CancelMessageMoveTaskResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn list_message_move_tasks<'a>(
        &'a self,
        _: &'a ListMessageMoveTasksReq,
    ) -> SqsFuture<'a, ListMessageMoveTasksResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn get_queue_authz_info<'a>(&'a self, _: &'a str) -> SqsFuture<'a, QueueAuthzInfo> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
}

#[tokio::test]
async fn tx_manager_commit_seq_survives_restart_monotonically_across_four_shards() {
    let dir = tempfile::tempdir().unwrap();
    let shard_paths: Vec<std::path::PathBuf> = (0..4)
        .map(|i| dir.path().join(format!("rdb-shard-{i}.img")))
        .collect();
    let slab = Arc::new(CountingSlab::default());
    let sqs = Arc::new(RecordingSqs::default());

    let open_four_shard_engine = |create: bool| -> Arc<RdbEngine> {
        let mut stores = Vec::with_capacity(4);
        for path in &shard_paths {
            let group = if create {
                Group::create_image(path, 32 << 20).expect("create shard image")
            } else {
                Group::open(std::slice::from_ref(path)).expect("reopen shard image")
            };
            stores.push(Arc::new(
                Store::new(group, Limits::default()).expect("store"),
            ));
        }
        let tbl_engine = Arc::new(TableEngine::new(
            Arc::clone(&stores[0]),
            Arc::clone(&slab) as Arc<dyn SlabPort>,
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        ));
        let ensure: Arc<dyn PlatformTableEnsurePort> =
            Arc::new(LocalEnsure(Arc::clone(&tbl_engine)));
        let platform = PlatformTableClient::new(tbl_engine as Arc<dyn TablePort>, ensure);
        let router: Arc<dyn rdb::RdbStoreRouter> = Arc::new(MultiShardRouter { stores });
        RdbEngine::open(
            router,
            Arc::clone(&slab) as Arc<dyn SlabPort>,
            platform,
            Some(Arc::clone(&sqs) as Arc<dyn SqsPort>),
            RdbConfig::default(),
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        )
    };

    let s = RdbSessionContext::default();
    let (seq_after_first, seq_before_restart) = {
        let eng = open_four_shard_engine(true);
        eng.execute_statement(&s, "CREATE TABLE kv (id INT4 PRIMARY KEY, val TEXT)", &[])
            .await
            .unwrap();
        eng.execute_statement(&s, "INSERT INTO kv (id, val) VALUES (1, 'v1')", &[])
            .await
            .unwrap();
        let seq1 = eng.pin_time_travel("rdb/pin_seq1").unwrap();
        assert!(seq1 > 1);
        eng.execute_statement(&s, "UPDATE kv SET val = 'v2' WHERE id = 1", &[])
            .await
            .unwrap();
        let seq2 = eng.pin_time_travel("rdb/pin_seq2").unwrap();
        assert!(seq2 > seq1);
        (seq1, seq2)
    };

    // Full restart across all 4 shards: commit_seq MUST NOT reset to 1!
    let reopened = open_four_shard_engine(false);
    assert_eq!(
        reopened.current_commit_seq(),
        seq_before_restart,
        "commit_seq must recover monotonically from persisted shard metadata"
    );
    reopened
        .execute_statement(&s, "UPDATE kv SET val = 'v3' WHERE id = 1", &[])
        .await
        .unwrap();
    let seq_after_restart = reopened.current_commit_seq();
    assert!(
        seq_after_restart > seq_before_restart,
        "post-restart commit_seq ({seq_after_restart}) must exceed pre-restart ({seq_before_restart})"
    );

    // Time-travel AS OF SYSTEM TIME across the restart boundary preserves exact history.
    let hist_v1 = reopened
        .execute_statement(
            &s,
            &format!("SELECT val FROM kv AS OF SYSTEM TIME {seq_after_first} WHERE id = 1"),
            &[],
        )
        .await
        .unwrap();
    assert_eq!(hist_v1.rows[0].values[0], RdbValue::Text("v1".into()));

    let hist_v2 = reopened
        .execute_statement(
            &s,
            &format!("SELECT val FROM kv AS OF SYSTEM TIME {seq_before_restart} WHERE id = 1"),
            &[],
        )
        .await
        .unwrap();
    assert_eq!(hist_v2.rows[0].values[0], RdbValue::Text("v2".into()));

    let live = reopened
        .execute_statement(&s, "SELECT val FROM kv WHERE id = 1", &[])
        .await
        .unwrap();
    assert_eq!(live.rows[0].values[0], RdbValue::Text("v3".into()));
}

#[tokio::test]
async fn tx_manager_reaps_abandoned_idle_txs_releasing_locks_and_toast_and_caps_active_txs() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("reaper.img");
    let group = Group::create_image(&img, 32 << 20).unwrap();
    let store = Arc::new(Store::new(group, Limits::default()).unwrap());
    let slab = Arc::new(CountingSlab::default());
    let tbl_engine = Arc::new(TableEngine::new(
        Arc::clone(&store),
        Arc::clone(&slab) as Arc<dyn SlabPort>,
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    ));
    let ensure: Arc<dyn PlatformTableEnsurePort> = Arc::new(LocalEnsure(Arc::clone(&tbl_engine)));
    let platform = PlatformTableClient::new(tbl_engine as Arc<dyn TablePort>, ensure);
    let clock = Arc::new(AtomicTestClock::new(10_000));
    let cfg = RdbConfig {
        max_active_txs: 2,
        idle_in_transaction_timeout_ms: 5_000,
        ..RdbConfig::default()
    };
    let engine = RdbEngine::open_with_clock(
        Arc::new(SingleStoreRouter::new(Arc::clone(&store))),
        Arc::clone(&slab) as Arc<dyn SlabPort>,
        platform,
        None,
        cfg,
        Arc::clone(&clock) as Arc<dyn model::time::Clock>,
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );

    let s = RdbSessionContext::default();
    engine
        .execute_statement(
            &s,
            "CREATE TABLE blobs (id INT4 PRIMARY KEY, body TEXT)",
            &[],
        )
        .await
        .unwrap();
    engine
        .execute_statement(&s, "INSERT INTO blobs (id, body) VALUES (1, 'seed')", &[])
        .await
        .unwrap();
    assert_eq!(slab.live_refs(), 0);

    // Tx1 acquires FOR UPDATE lock on row 1 and allocates a >= 4 KiB TOAST extent, then abandons!
    let tx1 = engine
        .begin_tx(&s, RdbIsolationLevel::RepeatableRead, false)
        .await
        .unwrap()
        .tx_id;
    let mut s1 = s.clone();
    s1.tx_id = Some(tx1);
    engine
        .execute_statement(&s1, "SELECT id FROM blobs WHERE id = 1 FOR UPDATE", &[])
        .await
        .unwrap();
    let big_payload = "X".repeat(8192);
    engine
        .execute_statement(
            &s1,
            "INSERT INTO blobs (id, body) VALUES (2, $1)",
            &[RdbValue::Text(big_payload)],
        )
        .await
        .unwrap();
    assert!(slab.live_refs() > 0, "TOAST extent allocated during tx1");
    assert_eq!(engine.tx_manager().active_lock_count(), 1);

    // Tx2 fills MAX_ACTIVE_TXS=2 and cannot lock row 1 while tx1 is alive.
    let tx2 = engine
        .begin_tx(&s, RdbIsolationLevel::RepeatableRead, false)
        .await
        .unwrap()
        .tx_id;
    let mut s2 = s.clone();
    s2.tx_id = Some(tx2);
    let lock_err = engine
        .execute_statement(&s2, "SELECT id FROM blobs WHERE id = 1 FOR UPDATE", &[])
        .await
        .unwrap_err();
    assert_eq!(lock_err.code, RdbErrorCode::SerializationFailure);

    // Starting Tx3 while 2 active txs are alive MUST fail closed due to max_active_txs = 2!
    assert!(
        engine
            .begin_tx(&s, RdbIsolationLevel::ReadCommitted, false)
            .await
            .is_err()
    );

    // Advance deterministic clock past idle_in_transaction_timeout_ms (5s): reap releases tx1 & tx2!
    clock.advance(6_000);
    let reaped = engine.reap_idle_transactions();
    assert_eq!(reaped, 2);
    assert_eq!(engine.tx_manager().active_tx_count(), 0);
    assert_eq!(engine.tx_manager().active_lock_count(), 0);
    assert_eq!(
        slab.live_refs(),
        0,
        "exact zero TOAST extent leak after idle tx reap"
    );

    // Fresh Tx3 now succeeds AND acquires FOR UPDATE on row 1 cleanly!
    let tx3 = engine
        .begin_tx(&s, RdbIsolationLevel::RepeatableRead, false)
        .await
        .unwrap()
        .tx_id;
    let mut s3 = s.clone();
    s3.tx_id = Some(tx3);
    engine
        .execute_statement(&s3, "SELECT id FROM blobs WHERE id = 1 FOR UPDATE", &[])
        .await
        .unwrap();
    engine.commit_tx(&s3, tx3).await.unwrap();
}

#[tokio::test]
async fn tx_manager_atomic_kv_outbox_survives_sqs_outage_and_restart_drain_with_zero_residual() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("outbox-crash.img");
    let slab = Arc::new(CountingSlab::default());
    let sqs = Arc::new(ToggleSqs::new(true)); // SQS failing during initial commit!

    let open_engine = |create: bool| -> (Arc<Store>, Arc<RdbEngine>) {
        let group = if create {
            Group::create_image(&img, 32 << 20).unwrap()
        } else {
            Group::open(std::slice::from_ref(&img)).unwrap()
        };
        let store = Arc::new(Store::new(group, Limits::default()).unwrap());
        let tbl_engine = Arc::new(TableEngine::new(
            Arc::clone(&store),
            Arc::clone(&slab) as Arc<dyn SlabPort>,
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        ));
        let ensure: Arc<dyn PlatformTableEnsurePort> =
            Arc::new(LocalEnsure(Arc::clone(&tbl_engine)));
        let platform = PlatformTableClient::new(tbl_engine as Arc<dyn TablePort>, ensure);
        let engine = RdbEngine::open(
            Arc::new(SingleStoreRouter::new(Arc::clone(&store))),
            Arc::clone(&slab) as Arc<dyn SlabPort>,
            platform,
            Some(Arc::clone(&sqs) as Arc<dyn SqsPort>),
            RdbConfig::default(),
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        );
        (store, engine)
    };

    let s = RdbSessionContext::default();
    {
        let (store, eng) = open_engine(true);
        eng.execute_statement(&s, "CREATE EXTENSION IF NOT EXISTS aws_commons", &[])
            .await
            .unwrap();
        eng.execute_statement(&s, "CREATE EXTENSION IF NOT EXISTS aws_sqs", &[])
            .await
            .unwrap();
        eng.execute_statement(&s, "CREATE TABLE orders (id INT4 PRIMARY KEY)", &[])
            .await
            .unwrap();

        let tx_id = eng
            .begin_tx(&s, RdbIsolationLevel::ReadCommitted, false)
            .await
            .unwrap()
            .tx_id;
        let mut stx = s.clone();
        stx.tx_id = Some(tx_id);
        eng.execute_statement(&stx, "INSERT INTO orders (id) VALUES (77)", &[])
            .await
            .unwrap();
        eng.execute_statement(
            &stx,
            "SELECT aws_sqs.send_message(aws_commons.create_sqs_queue_arn('orders-q'), 'order-77-created')",
            &[],
        )
        .await
        .unwrap();
        // Commit persists both row 77 and the sealed GJRDO1 outbox record atomically; SQS is down.
        eng.commit_tx(&stx, tx_id).await.unwrap();
        assert!(sqs.messages().is_empty());
        let pending = rdb::mvcc::list_persisted_outbox(&store).unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].1.body, "order-77-created");
    }

    // Restart engine after SQS recovers -> startup/background drain delivers & deletes outbox key!
    sqs.set_fail(false);
    let (reopened_store, reopened_eng) = open_engine(false);
    let drained = reopened_eng.drain_pending_outbox().await.unwrap();
    assert_eq!(drained, 1);
    assert_eq!(sqs.messages().len(), 1);
    assert_eq!(sqs.messages()[0].message_body, "order-77-created");
    assert!(
        rdb::mvcc::list_persisted_outbox(&reopened_store)
            .unwrap()
            .is_empty(),
        "confirmed outbox key must be deleted leaving zero residual KV keys"
    );

    // Row 77 also survived restart intact.
    let rows = reopened_eng
        .execute_statement(&s, "SELECT id FROM orders WHERE id = 77", &[])
        .await
        .unwrap();
    assert_eq!(rows.rows.len(), 1);
    assert_eq!(rows.rows[0].values[0], RdbValue::Int4(77));
}

#[test]
fn rdb_catalog_cas_alloc_oid_concurrent_and_cross_node_epoch_invalidation() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("catalog-cas.img");
    let group = Group::create_image(&img, 32 << 20).unwrap();
    let store = Arc::new(Store::new(group, Limits::default()).unwrap());
    let slab = Arc::new(CountingSlab::default());
    let tbl_engine = Arc::new(TableEngine::new(
        Arc::clone(&store),
        Arc::clone(&slab) as Arc<dyn SlabPort>,
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    ));
    let ensure: Arc<dyn PlatformTableEnsurePort> = Arc::new(LocalEnsure(Arc::clone(&tbl_engine)));
    let platform = PlatformTableClient::new(tbl_engine as Arc<dyn TablePort>, ensure);

    // Two distinct RdbCatalog instances (simulating two nodes sharing _gamja.rdb.*).
    let cat_a = Arc::new(rdb::RdbCatalog::new(platform.clone()));
    let cat_b = Arc::new(rdb::RdbCatalog::new(platform));
    cat_a.ensure_bootstrap("default").unwrap();
    cat_b.ensure_bootstrap("default").unwrap();

    // 1. Concurrent CAS alloc_oid across 8 threads & 2 catalog nodes: ZERO duplicate OIDs!
    let mut handles = Vec::new();
    for worker in 0..8 {
        let cat = if worker % 2 == 0 {
            Arc::clone(&cat_a)
        } else {
            Arc::clone(&cat_b)
        };
        handles.push(std::thread::spawn(move || {
            let mut oids = Vec::with_capacity(16);
            for _ in 0..16 {
                oids.push(cat.alloc_oid("default").expect("cas alloc_oid"));
            }
            oids
        }));
    }
    let mut all_oids = std::collections::BTreeSet::new();
    for h in handles {
        for oid in h.join().unwrap() {
            assert!(
                all_oids.insert(oid),
                "duplicate OID {oid} allocated under concurrent CAS!"
            );
        }
    }
    assert_eq!(all_oids.len(), 8 * 16);

    // 2. Cross-node schema_epoch invalidation: cat_b caches table & index list at epoch E,
    //    cat_a mutates schema (bumping cluster.schema_epoch), cat_b IMMEDIATELY sees new schema!
    let db = cat_a.require_database("default", "postgres").unwrap();
    let tbl_oid = cat_a.alloc_oid("default").unwrap();
    let mut tbl = rdb::TableMeta {
        table_oid: tbl_oid,
        db_id: db.db_id,
        schema_name: "public".into(),
        name: "shared_tbl".into(),
        owner: "postgres".into(),
        columns: Vec::new(),
        constraints: Vec::new(),
        primary_key_cols: Vec::new(),
        schema_version: 1,
        created_at_ms: 1,
    };
    cat_a.put_table("default", &tbl).unwrap();
    assert_eq!(
        cat_b
            .get_table(db.db_id, "public", "shared_tbl")
            .unwrap()
            .unwrap()
            .schema_version,
        1
    );
    assert!(cat_b.list_indexes(db.db_id).unwrap().is_empty());

    // Node A upgrades schema_version to 2 and creates an index.
    tbl.schema_version = 2;
    cat_a.put_table("default", &tbl).unwrap();
    let ix_oid = cat_a.alloc_oid("default").unwrap();
    cat_a
        .put_index(
            "default",
            &rdb::catalog::IndexMeta {
                index_oid: ix_oid,
                db_id: db.db_id,
                schema_name: "public".into(),
                table_oid: tbl_oid,
                table_name: "shared_tbl".into(),
                name: "shared_tbl_idx".into(),
                unique: false,
                method: rdb::catalog::IndexMethod::BTree,
                columns: vec!["id".into()],
                vector_op_class: None,
                created_at_ms: 2,
            },
        )
        .unwrap();

    // Node B must immediately observe version 2 and the new index (no stale cache hit!).
    assert_eq!(
        cat_b
            .get_table(db.db_id, "public", "shared_tbl")
            .unwrap()
            .unwrap()
            .schema_version,
        2
    );
    assert_eq!(cat_b.list_indexes(db.db_id).unwrap().len(), 1);
}

#[tokio::test]
async fn postgres_bootstrap_role_has_rds_iam_and_optional_scram_from_day_zero() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("bootstrap-role.img");
    let group = Group::create_image(&img, 32 << 20).unwrap();
    let store = Arc::new(Store::new(group, Limits::default()).unwrap());
    let slab = Arc::new(CountingSlab::default());
    let tbl_engine = Arc::new(TableEngine::new(
        Arc::clone(&store),
        Arc::clone(&slab) as Arc<dyn SlabPort>,
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    ));
    let ensure: Arc<dyn PlatformTableEnsurePort> = Arc::new(LocalEnsure(Arc::clone(&tbl_engine)));
    let platform = PlatformTableClient::new(tbl_engine as Arc<dyn TablePort>, ensure);
    let cfg = RdbConfig {
        bootstrap_scram_verifier: Some(
            rdb::catalog::scram::hash_scram_sha256("init-pg-pw").unwrap(),
        ),
        ..RdbConfig::default()
    };
    let engine = RdbEngine::open(
        Arc::new(SingleStoreRouter::new(store)),
        slab,
        platform,
        None,
        cfg,
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );
    let info = engine
        .get_role_auth_info("default", "postgres")
        .await
        .unwrap();
    assert!(info.can_login);
    assert!(info.is_superuser);
    assert!(
        info.has_rds_iam,
        "bootstrapped postgres role must belong to rds_iam"
    );
    assert!(info.scram_verifier.is_some());
}
