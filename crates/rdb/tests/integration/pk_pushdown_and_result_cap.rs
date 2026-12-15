//! Integration & regression tests for #1584 on a 4-shard (`K = 4`) `RdbEngine`:
//! 1. Single-column primary-key `ORDER BY pk ASC LIMIT` pushdown & keyset seek (`pk > $1`, `pk >= $1`).
//! 2. Composite 2-column primary-key `ORDER BY a, b ASC LIMIT` pushdown & row-value keyset seek
//!    (`(a, b) > ($1, $2)`, `(a, b) >= ($1, $2)`, flipped `($1, $2) < (a, b)`, `(a, b) = ($1, $2)`),
//!    plus SQL 3-valued NULL semantics for row-value comparisons.
//! 3. Negative pushdown regressions: `ORDER BY pk DESC`, `ORDER BY non_pk`, `JOIN`,
//!    aggregates/`GROUP BY`/`HAVING`, and `DISTINCT` never falsely push down `LIMIT` or skip sort.
//! 4. Engine-side `RdbResultCap` (`max_rows`, `max_bytes`, `MAX_RDB_WIRE_FRAME_BYTES` ceiling,
//!    `SHOW`/`EXPLAIN` capping, writes never truncated, invalid cap rejection, restart survival).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use bytes::Bytes;
use contracts::{
    rdb::{
        MAX_RDB_RESULT_CAP_BYTES, MAX_RDB_RESULT_CAP_ROWS, MAX_RDB_WIRE_FRAME_BYTES, RdbColumnType,
        RdbCommandTag, RdbErrorCode, RdbIsolationLevel, RdbPort, RdbResponse, RdbResultCap,
        RdbSessionContext, RdbValue, encode_rdb_response, rdb_query_result_frame_bytes,
    },
    slab::{Codec, CompactReport, ContentId, ExtentPtr, SlabId, SlabPort},
    sqs::{self, SendMessageReq, SendMessageResp, SqsFuture, SqsPort},
    table::{
        EnsurePlatformTablesReply, EnsurePlatformTablesRequest, EnsuredPlatformTable,
        PlatformTableClient, PlatformTableEnsurePort, TableId, TableName, TablePort,
    },
};
use model::{Error, Result, cdc::Sketch};
use parking_lot::Mutex;
use rdb::{
    RdbConfig, RdbEngine, RdbStoreRouter, shard_key_for_database,
    storage::{
        keys::{encode_order_key, table_row_key},
        tuple::encode_tuple,
    },
};
use std::{
    collections::BTreeMap,
    io::Read,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use table::engine::TableEngine;
use volume::{KvOp, Limits, Store, device::Group};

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
struct InMemorySlab {
    live: Mutex<BTreeMap<u32, (Bytes, usize)>>,
    next_off: Mutex<u32>,
    extent_reads: AtomicUsize,
}

impl SlabPort for InMemorySlab {
    fn put(&self, raw: &[u8]) -> Result<ExtentPtr> {
        let mut off_guard = self.next_off.lock();
        let off = *off_guard;
        *off_guard = off.saturating_add(raw.len() as u32 + 64);
        self.live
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
        if let Some((_, refs)) = self.live.lock().get_mut(&ptr.byte_offset) {
            *refs += 1;
            return Ok(*ptr);
        }
        Err(Error::NotFound)
    }

    fn get(&self, ptr: &ExtentPtr) -> Result<Bytes> {
        self.extent_reads.fetch_add(1, Ordering::Relaxed);
        self.live
            .lock()
            .get(&ptr.byte_offset)
            .map(|(b, _)| b.clone())
            .ok_or(Error::NotFound)
    }

    fn get_batch(&self, ptrs: &[ExtentPtr]) -> Result<Vec<Bytes>> {
        ptrs.iter().map(|p| self.get(p)).collect()
    }

    fn release(&self, ptr: &ExtentPtr) -> Result<()> {
        let mut live = self.live.lock();
        if let Some(entry) = live.get_mut(&ptr.byte_offset) {
            entry.1 = entry.1.saturating_sub(1);
            if entry.1 == 0 {
                live.remove(&ptr.byte_offset);
            }
        }
        Ok(())
    }

    fn compact(&self) -> Result<CompactReport> {
        Ok(CompactReport::default())
    }
}

struct FourShardRouter {
    stores: Vec<Arc<Store>>,
}

impl RdbStoreRouter for FourShardRouter {
    fn store_for_shard(&self, shard_key: &[u8]) -> Result<Arc<Store>> {
        let h = blake3::hash(shard_key);
        let idx = (u64::from_le_bytes(h.as_bytes()[..8].try_into().unwrap()) as usize)
            % self.stores.len();
        Ok(Arc::clone(&self.stores[idx]))
    }

    fn all_stores(&self) -> Vec<Arc<Store>> {
        self.stores.clone()
    }
}

#[derive(Default)]
struct RecordingSqs {
    sent: AtomicUsize,
}

macro_rules! unused_sqs_methods {
    ($($name:ident($request:ty) -> $response:ty),* $(,)?) => {
        $(fn $name<'a>(&'a self, _: &'a $request) -> SqsFuture<'a, $response> {
            Box::pin(async { Err(sqs::SqsError::internal("unexpected SQS call")) })
        })*
    };
}

impl SqsPort for RecordingSqs {
    fn get_queue_url<'a>(
        &'a self,
        req: &'a sqs::GetQueueUrlReq,
    ) -> SqsFuture<'a, sqs::GetQueueUrlResp> {
        Box::pin(async move {
            Ok(sqs::GetQueueUrlResp {
                queue_url: format!(
                    "https://sqs.us-east-1.gamja.local/{}/{}",
                    req.namespace, req.queue_name
                ),
            })
        })
    }

    fn send_message<'a>(&'a self, _: &'a SendMessageReq) -> SqsFuture<'a, SendMessageResp> {
        self.sent.fetch_add(1, Ordering::Relaxed);
        Box::pin(async {
            Ok(SendMessageResp {
                message_id: "recorded".into(),
                md5_of_message_body: String::new(),
                md5_of_message_attributes: None,
                md5_of_message_system_attributes: None,
                sequence_number: None,
            })
        })
    }

    unused_sqs_methods! {
        create_queue(sqs::CreateQueueReq) -> sqs::CreateQueueResp,
        delete_queue(sqs::DeleteQueueReq) -> (),
        get_queue_attributes(sqs::GetQueueAttributesReq) -> sqs::GetQueueAttributesResp,
        set_queue_attributes(sqs::SetQueueAttributesReq) -> (),
        list_queues(sqs::ListQueuesReq) -> sqs::ListQueuesResp,
        purge_queue(sqs::PurgeQueueReq) -> (),
        send_message_batch(sqs::SendMessageBatchReq) -> sqs::SendMessageBatchResp,
        receive_message(sqs::ReceiveMessageReq) -> sqs::ReceiveMessageResp,
        delete_message(sqs::DeleteMessageReq) -> (),
        delete_message_batch(sqs::DeleteMessageBatchReq) -> sqs::DeleteMessageBatchResp,
        change_message_visibility(sqs::ChangeMessageVisibilityReq) -> (),
        change_message_visibility_batch(sqs::ChangeMessageVisibilityBatchReq) -> sqs::ChangeMessageVisibilityBatchResp,
        add_permission(sqs::AddPermissionReq) -> (),
        remove_permission(sqs::RemovePermissionReq) -> (),
        tag_queue(sqs::TagQueueReq) -> (),
        untag_queue(sqs::UntagQueueReq) -> (),
        list_queue_tags(sqs::ListQueueTagsReq) -> sqs::ListQueueTagsResp,
        list_dead_letter_source_queues(sqs::ListDeadLetterSourceQueuesReq) -> sqs::ListDeadLetterSourceQueuesResp,
        start_message_move_task(sqs::StartMessageMoveTaskReq) -> sqs::StartMessageMoveTaskResp,
        cancel_message_move_task(sqs::CancelMessageMoveTaskReq) -> sqs::CancelMessageMoveTaskResp,
        list_message_move_tasks(sqs::ListMessageMoveTasksReq) -> sqs::ListMessageMoveTasksResp,
        get_queue_authz_info(str) -> sqs::QueueAuthzInfo,
    }
}

struct FourShardFixture {
    _dir: tempfile::TempDir,
    shard_paths: Vec<PathBuf>,
    cat_path: PathBuf,
    stores: Vec<Arc<Store>>,
    slab: Arc<InMemorySlab>,
    cat_slab: Arc<InMemorySlab>,
    sqs: Arc<RecordingSqs>,
    engine: Arc<RdbEngine>,
}

impl FourShardFixture {
    fn new(config: RdbConfig, image_bytes: u64) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let shard_paths: Vec<PathBuf> = (0..4)
            .map(|i| dir.path().join(format!("shard-{i}.img")))
            .collect();
        let cat_path = dir.path().join("catalog.img");
        let slab = Arc::new(InMemorySlab::default());
        let cat_slab = Arc::new(InMemorySlab::default());
        let sqs = Arc::new(RecordingSqs::default());
        let (stores, engine) = Self::open_engine(
            &shard_paths,
            &cat_path,
            Some(image_bytes),
            &slab,
            &cat_slab,
            &sqs,
            config,
        );
        Self {
            _dir: dir,
            shard_paths,
            cat_path,
            stores,
            slab,
            cat_slab,
            sqs,
            engine,
        }
    }

    fn open_engine(
        shard_paths: &[PathBuf],
        cat_path: &PathBuf,
        create_bytes: Option<u64>,
        slab: &Arc<InMemorySlab>,
        cat_slab: &Arc<InMemorySlab>,
        sqs: &Arc<RecordingSqs>,
        config: RdbConfig,
    ) -> (Vec<Arc<Store>>, Arc<RdbEngine>) {
        let mut stores = Vec::with_capacity(shard_paths.len());
        for path in shard_paths {
            let group = match create_bytes {
                Some(sz) => Group::create_image(path, sz).unwrap(),
                None => Group::open(std::slice::from_ref(path)).unwrap(),
            };
            stores.push(Arc::new(Store::new(group, Limits::default()).unwrap()));
        }
        let cat_group = match create_bytes {
            Some(_) => Group::create_image(cat_path, 32 << 20).unwrap(),
            None => Group::open(std::slice::from_ref(cat_path)).unwrap(),
        };
        let cat_store = Arc::new(Store::new(cat_group, Limits::default()).unwrap());
        let tbl_engine = Arc::new(TableEngine::new(
            cat_store,
            Arc::clone(cat_slab) as Arc<dyn SlabPort>,
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        ));
        let ensure: Arc<dyn PlatformTableEnsurePort> =
            Arc::new(LocalEnsure(Arc::clone(&tbl_engine)));
        let platform = PlatformTableClient::new(tbl_engine as Arc<dyn TablePort>, ensure);
        let router: Arc<dyn RdbStoreRouter> = Arc::new(FourShardRouter {
            stores: stores.clone(),
        });
        let engine = RdbEngine::open(
            router,
            Arc::clone(slab) as Arc<dyn SlabPort>,
            platform,
            Some(Arc::clone(sqs) as Arc<dyn SqsPort>),
            config,
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        );
        (stores, engine)
    }

    fn restart(self, config: RdbConfig) -> Self {
        let Self {
            _dir,
            shard_paths,
            cat_path,
            stores,
            slab,
            cat_slab,
            sqs,
            engine,
        } = self;
        drop(engine);
        drop(stores);
        let (stores, engine) = Self::open_engine(
            &shard_paths,
            &cat_path,
            None,
            &slab,
            &cat_slab,
            &sqs,
            config,
        );
        Self {
            _dir,
            shard_paths,
            cat_path,
            stores,
            slab,
            cat_slab,
            sqs,
            engine,
        }
    }

    fn store_for_db(&self, root_db_id: u32) -> Arc<Store> {
        let key = shard_key_for_database(root_db_id);
        let h = blake3::hash(&key);
        let idx = (u64::from_le_bytes(h.as_bytes()[..8].try_into().unwrap()) as usize)
            % self.stores.len();
        Arc::clone(&self.stores[idx])
    }

    fn seed_rows(
        &self,
        db_name: &str,
        table_name: &str,
        count: usize,
        mut make_row: impl FnMut(usize) -> (Vec<RdbValue>, Vec<RdbValue>),
    ) {
        let db = self
            .engine
            .catalog()
            .require_database("default", db_name)
            .unwrap();
        let tbl = self
            .engine
            .catalog()
            .get_table(db.db_id, "public", table_name)
            .unwrap()
            .unwrap();
        let root_db_id = db.parent_db_id.unwrap_or(db.db_id);
        let store = self.store_for_db(root_db_id);
        let col_types: Vec<RdbColumnType> =
            tbl.columns.iter().map(|c| c.col_type.clone()).collect();
        const BATCH: usize = 4_000;
        let mut batch: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(BATCH);
        let flush = |batch: &mut Vec<(Vec<u8>, Vec<u8>)>| {
            let ops: Vec<KvOp<'_>> = batch
                .iter()
                .map(|(k, v)| KvOp::Put(k.as_slice(), v.as_slice()))
                .collect();
            store.commit_kv_ops(&ops, Duration::from_secs(30)).unwrap();
            batch.clear();
        };
        for i in 0..count {
            let (pk_vals, row_vals) = make_row(i);
            let rk = table_row_key(root_db_id, tbl.table_oid, &encode_order_key(&pk_vals));
            let enc = encode_tuple(
                tbl.schema_version,
                &col_types,
                &row_vals,
                self.slab.as_ref(),
            )
            .unwrap();
            batch.push((rk, enc.bytes));
            if batch.len() >= BATCH {
                flush(&mut batch);
            }
        }
        if !batch.is_empty() {
            flush(&mut batch);
        }
    }
}

fn sess() -> RdbSessionContext {
    RdbSessionContext::default()
}

fn int8(v: &RdbValue) -> i64 {
    match v {
        RdbValue::Int8(n) => *n,
        RdbValue::Int4(n) => i64::from(*n),
        other => panic!("expected integer, got {other:?}"),
    }
}

mod scale {
    use super::*;
    #[tokio::test]
    async fn single_pk_restart() {
        single(4000).await
    }
    #[tokio::test]
    #[ignore = "heavy: million-row single key"]
    async fn single_pk_order_pushdown_keyset_seek_and_restart_survival() {
        single(1_000_000).await
    }
    #[tokio::test]
    async fn composite_pk_seek() {
        composite(40).await
    }
    #[tokio::test]
    #[ignore = "heavy: million-row composite key"]
    async fn composite_pk_row_value_keyset_seek_and_sql_null_semantics() {
        composite(10_000).await
    }
}
#[cfg(test)]
async fn single(rows: usize) {
    let end = rows as i64;
    let fix = FourShardFixture::new(RdbConfig::default(), 512 << 20);
    let s = sess();
    fix.engine
        .execute_statement(
            &s,
            "CREATE TABLE items (pk BIGINT PRIMARY KEY, bucket INT NOT NULL, label TEXT NOT NULL)",
            &[],
        )
        .await
        .unwrap();
    fix.seed_rows("postgres", "items", rows, |i| {
        let pk = (i + 1) as i64;
        let bucket = (i % 4) as i32;
        (
            vec![RdbValue::Int8(pk)],
            vec![
                RdbValue::Int8(pk),
                RdbValue::Int4(bucket),
                RdbValue::Text(format!("row-{pk}")),
            ],
        )
    });

    // First page: ORDER BY pk ASC LIMIT 200 visits at most 200 rows.
    let before = fix.engine.rows_scanned();
    let page1 = fix
        .engine
        .execute_statement(
            &s,
            "SELECT * FROM items WHERE pk > $1 ORDER BY pk LIMIT 200",
            &[RdbValue::Int8(0)],
        )
        .await
        .unwrap();
    let scanned1 = fix.engine.rows_scanned() - before;
    assert_eq!(page1.rows.len(), 200);
    assert_eq!(int8(&page1.rows[0].values[0]), 1);
    assert_eq!(int8(&page1.rows[199].values[0]), 200);
    assert!(
        scanned1 <= 200,
        "expected <= 200 rows scanned on first page, got {scanned1}"
    );

    // Seek directly to the final page without scanning the table.
    let before = fix.engine.rows_scanned();
    let tail = fix
        .engine
        .execute_statement(
            &s,
            "SELECT * FROM items WHERE pk > $1 ORDER BY pk LIMIT 200",
            &[RdbValue::Int8(end - 300)],
        )
        .await
        .unwrap();
    let scanned_tail = fix.engine.rows_scanned() - before;
    assert_eq!(tail.rows.len(), 200);
    assert_eq!(int8(&tail.rows[0].values[0]), end - 299);
    assert_eq!(int8(&tail.rows[199].values[0]), end - 100);
    assert!(
        scanned_tail <= 200,
        "expected <= 200 rows scanned near end of table, got {scanned_tail}"
    );

    // Additional predicate: visits at most 200 accepted + rows rejected by bucket filter (1 in 4 match => ~800).
    let before = fix.engine.rows_scanned();
    let filtered = fix
        .engine
        .execute_statement(
            &s,
            "SELECT * FROM items WHERE pk >= $1 AND bucket = 0 ORDER BY pk LIMIT 200",
            &[RdbValue::Int8(end - 1999)],
        )
        .await
        .unwrap();
    let scanned_filtered = fix.engine.rows_scanned() - before;
    assert_eq!(filtered.rows.len(), 200);
    assert_eq!(int8(&filtered.rows[0].values[0]), end - 1999);
    assert!(
        scanned_filtered <= 800,
        "expected <= 800 rows scanned (200 matched + 600 rejected), got {scanned_filtered}"
    );

    // Survives restart across all 4 shards.
    let fix = fix.restart(RdbConfig::default());
    let before = fix.engine.rows_scanned();
    let after_restart = fix
        .engine
        .execute_statement(
            &s,
            "SELECT * FROM items WHERE pk > $1 ORDER BY pk LIMIT 200",
            &[RdbValue::Int8(end - 150)],
        )
        .await
        .unwrap();
    let scanned_restart = fix.engine.rows_scanned() - before;
    assert_eq!(after_restart.rows.len(), 150);
    assert_eq!(int8(&after_restart.rows[0].values[0]), end - 149);
    assert_eq!(int8(&after_restart.rows[149].values[0]), end);
    assert!(scanned_restart <= 150);
}

#[cfg(test)]
async fn composite(tenants: usize) {
    let end = tenants as i64;
    const PER_TENANT: usize = 100;
    let fix = FourShardFixture::new(RdbConfig::default(), 512 << 20);
    let s = sess();
    fix.engine
        .execute_statement(
            &s,
            "CREATE TABLE events (a BIGINT NOT NULL, b BIGINT NOT NULL, v TEXT NOT NULL, PRIMARY KEY (a, b))",
            &[],
        )
        .await
        .unwrap();
    fix.seed_rows("postgres", "events", tenants * PER_TENANT, |i| {
        let a = (i / PER_TENANT) as i64;
        let b = (i % PER_TENANT) as i64;
        (
            vec![RdbValue::Int8(a), RdbValue::Int8(b)],
            vec![
                RdbValue::Int8(a),
                RdbValue::Int8(b),
                RdbValue::Text(format!("e-{a}-{b}")),
            ],
        )
    });

    // First page via (a, b) > (-1, 0) ORDER BY a, b LIMIT 200.
    let before = fix.engine.rows_scanned();
    let p1 = fix
        .engine
        .execute_statement(
            &s,
            "SELECT a, b FROM events WHERE (a, b) > ($1, $2) ORDER BY a, b LIMIT 200",
            &[RdbValue::Int8(-1), RdbValue::Int8(0)],
        )
        .await
        .unwrap();
    let scanned1 = fix.engine.rows_scanned() - before;
    assert_eq!(p1.rows.len(), 200);
    assert_eq!(
        (int8(&p1.rows[0].values[0]), int8(&p1.rows[0].values[1])),
        (0, 0)
    );
    assert_eq!(
        (int8(&p1.rows[199].values[0]), int8(&p1.rows[199].values[1])),
        (1, 99)
    );
    assert!(scanned1 <= 200, "first page scanned {scanned1} > 200");

    // Cursor near end of table: (a, b) > (end - 3, 50) crosses tenant boundary cleanly.
    let before = fix.engine.rows_scanned();
    let tail = fix
        .engine
        .execute_statement(
            &s,
            "SELECT a, b FROM events WHERE (a, b) > ($1, $2) ORDER BY a, b LIMIT 200",
            &[RdbValue::Int8(end - 3), RdbValue::Int8(50)],
        )
        .await
        .unwrap();
    let scanned_tail = fix.engine.rows_scanned() - before;
    assert_eq!(tail.rows.len(), 200);
    assert_eq!(
        (int8(&tail.rows[0].values[0]), int8(&tail.rows[0].values[1])),
        (end - 3, 51)
    );
    assert_eq!(
        (
            int8(&tail.rows[49].values[0]),
            int8(&tail.rows[49].values[1])
        ),
        (end - 2, 0)
    );
    assert_eq!(
        (
            int8(&tail.rows[199].values[0]),
            int8(&tail.rows[199].values[1])
        ),
        (end - 1, 50)
    );
    assert!(
        scanned_tail <= 200,
        "tail page scanned {scanned_tail} > 200"
    );

    // Flipped comparison `($1, $2) <= (a, b)` and exact equality `(a, b) = ($1, $2)` (PkPoint).
    let before = fix.engine.rows_scanned();
    let eq = fix
        .engine
        .execute_statement(
            &s,
            "SELECT a, b FROM events WHERE (a, b) = ($1, $2)",
            &[RdbValue::Int8(end - 1), RdbValue::Int8(99)],
        )
        .await
        .unwrap();
    assert_eq!(eq.rows.len(), 1);
    assert_eq!(fix.engine.rows_scanned() - before, 1);

    let before = fix.engine.rows_scanned();
    let flipped = fix
        .engine
        .execute_statement(
            &s,
            "SELECT a, b FROM events WHERE ($1, $2) < (a, b) ORDER BY a, b LIMIT 5",
            &[RdbValue::Int8(end - 1), RdbValue::Int8(94)],
        )
        .await
        .unwrap();
    assert_eq!(flipped.rows.len(), 5);
    assert_eq!(
        (
            int8(&flipped.rows[0].values[0]),
            int8(&flipped.rows[0].values[1])
        ),
        (end - 1, 95)
    );
    assert!(fix.engine.rows_scanned() - before <= 5);

    // SQL 3-valued NULL semantics in row-value comparison:
    // (2, 0) > (1, NULL) is TRUE; (1, 5) > (1, NULL) is NULL; (1, 2) = (2, NULL) is FALSE.
    let null_cmp = fix
        .engine
        .execute_statement(
            &s,
            "SELECT (2, 0) > (1, NULL), (1, 5) > (1, NULL), (1, 2) = (2, NULL), (1, 2) = (1, NULL)",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(
        null_cmp.rows[0].values,
        vec![
            RdbValue::Bool(true),
            RdbValue::Null,
            RdbValue::Bool(false),
            RdbValue::Null,
        ]
    );
}

#[tokio::test]
async fn negative_pushdown_regressions_keep_exact_order_and_semantics() {
    let fix = FourShardFixture::new(RdbConfig::default(), 32 << 20);
    let s = sess();
    fix.engine
        .execute_statement(
            &s,
            "CREATE TABLE t1 (pk BIGINT PRIMARY KEY, val BIGINT NOT NULL, grp BIGINT NOT NULL)",
            &[],
        )
        .await
        .unwrap();
    fix.engine
        .execute_statement(
            &s,
            "CREATE TABLE t2 (id BIGINT PRIMARY KEY, note TEXT NOT NULL)",
            &[],
        )
        .await
        .unwrap();
    fix.seed_rows("postgres", "t1", 500, |i| {
        let pk = (i + 1) as i64;
        let val = (500 - i) as i64;
        let grp = (i % 5) as i64;
        (
            vec![RdbValue::Int8(pk)],
            vec![RdbValue::Int8(pk), RdbValue::Int8(val), RdbValue::Int8(grp)],
        )
    });
    fix.seed_rows("postgres", "t2", 500, |i| {
        let id = (i + 1) as i64;
        (
            vec![RdbValue::Int8(id)],
            vec![RdbValue::Int8(id), RdbValue::Text(format!("n-{id}"))],
        )
    });

    // 1. ORDER BY pk DESC must NOT push down LIMIT and must return highest PKs first.
    let before = fix.engine.rows_scanned();
    let desc = fix
        .engine
        .execute_statement(&s, "SELECT pk FROM t1 ORDER BY pk DESC LIMIT 5", &[])
        .await
        .unwrap();
    assert_eq!(
        desc.rows
            .iter()
            .map(|r| int8(&r.values[0]))
            .collect::<Vec<_>>(),
        vec![500, 499, 498, 497, 496]
    );
    assert_eq!(fix.engine.rows_scanned() - before, 500);

    // 2. ORDER BY non-PK column must NOT push down LIMIT.
    let before = fix.engine.rows_scanned();
    let non_pk = fix
        .engine
        .execute_statement(&s, "SELECT pk, val FROM t1 ORDER BY val ASC LIMIT 5", &[])
        .await
        .unwrap();
    assert_eq!(
        non_pk
            .rows
            .iter()
            .map(|r| int8(&r.values[1]))
            .collect::<Vec<_>>(),
        vec![1, 2, 3, 4, 5]
    );
    assert_eq!(fix.engine.rows_scanned() - before, 500);

    // 3. JOIN must NOT push down LIMIT.
    let before = fix.engine.rows_scanned();
    let joined = fix
        .engine
        .execute_statement(
            &s,
            "SELECT t1.pk, t2.note FROM t1 JOIN t2 ON t1.pk = t2.id ORDER BY t1.pk LIMIT 5",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(joined.rows.len(), 5);
    assert_eq!(int8(&joined.rows[0].values[0]), 1);
    assert!(fix.engine.rows_scanned() - before >= 500);

    // 4. GROUP BY / aggregate / HAVING must NOT push down LIMIT.
    let before = fix.engine.rows_scanned();
    let agg = fix
        .engine
        .execute_statement(
            &s,
            "SELECT grp, COUNT(*) FROM t1 GROUP BY grp HAVING COUNT(*) = 100 ORDER BY grp LIMIT 3",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(agg.rows.len(), 3);
    assert_eq!(int8(&agg.rows[0].values[1]), 100);
    assert_eq!(fix.engine.rows_scanned() - before, 500);

    // 5. DISTINCT must NOT push down LIMIT (duplicate `grp` values across all 500 rows).
    let before = fix.engine.rows_scanned();
    let dist = fix
        .engine
        .execute_statement(&s, "SELECT DISTINCT grp FROM t1 ORDER BY grp LIMIT 3", &[])
        .await
        .unwrap();
    assert_eq!(
        dist.rows
            .iter()
            .map(|r| int8(&r.values[0]))
            .collect::<Vec<_>>(),
        vec![0, 1, 2]
    );
    assert_eq!(fix.engine.rows_scanned() - before, 500);
}

#[tokio::test]
async fn engine_result_cap_bounds_streaming_reads_frame_limit_and_never_truncates_writes() {
    // Use tight max_query_bytes (512 KiB) so uncapped full scan would OOM while capped scan succeeds.
    let cfg = RdbConfig {
        max_query_bytes: 512 * 1024,
        ..RdbConfig::default()
    };
    let fix = FourShardFixture::new(cfg, 64 << 20);
    let s = sess();
    fix.engine
        .execute_statement(
            &s,
            "CREATE TABLE big (pk BIGINT PRIMARY KEY, body TEXT)",
            &[],
        )
        .await
        .unwrap();
    // 2,000 rows * 1,000 bytes ~= 2 MiB > 512 KiB max_query_bytes.
    let payload = "p".repeat(1_000);
    fix.seed_rows("postgres", "big", 2_000, |i| {
        let pk = (i + 1) as i64;
        let body = if i == 0 {
            RdbValue::Null
        } else {
            RdbValue::Text(format!("{pk}:{payload}"))
        };
        (vec![RdbValue::Int8(pk)], vec![RdbValue::Int8(pk), body])
    });

    // Uncapped SELECT * hits OutOfMemory.
    let err = fix
        .engine
        .execute_statement(&s, "SELECT * FROM big", &[])
        .await
        .unwrap_err();
    assert_eq!(err.code, RdbErrorCode::OutOfMemory);

    // Capped by max_rows: stops after 101 scanned rows, returns 100 rows + truncated=true.
    let before = fix.engine.rows_scanned();
    let by_rows = fix
        .engine
        .execute_statement_capped(
            &s,
            "SELECT * FROM big ORDER BY pk",
            &[],
            Some(RdbResultCap {
                max_rows: Some(100),
                max_bytes: None,
            }),
        )
        .await
        .unwrap();
    assert_eq!(by_rows.rows.len(), 100);
    assert!(by_rows.truncated);
    assert_eq!(by_rows.command_tag, RdbCommandTag::Select(100));
    assert_eq!(fix.engine.rows_scanned() - before, 101);
    let frame = encode_rdb_response(&RdbResponse::Query(by_rows)).unwrap();
    assert!(frame.len() <= MAX_RDB_WIRE_FRAME_BYTES);

    // SQL LIMIT <= max_rows: stops immediately at LIMIT (no +1 probe) and truncated=false.
    let before = fix.engine.rows_scanned();
    let under_cap = fix
        .engine
        .execute_statement_capped(
            &s,
            "SELECT * FROM big ORDER BY pk LIMIT 50",
            &[],
            Some(RdbResultCap {
                max_rows: Some(100),
                max_bytes: None,
            }),
        )
        .await
        .unwrap();
    assert_eq!(under_cap.rows.len(), 50);
    assert!(!under_cap.truncated);
    assert_eq!(fix.engine.rows_scanned() - before, 50);

    // Capped by max_bytes: whole-row prefix <= 64 KiB, truncated=true, stops before OOM.
    let by_bytes = fix
        .engine
        .execute_statement_capped(
            &s,
            "SELECT * FROM big ORDER BY pk",
            &[],
            Some(RdbResultCap {
                max_rows: None,
                max_bytes: Some(64 * 1024),
            }),
        )
        .await
        .unwrap();
    assert!(by_bytes.truncated);
    assert!(!by_bytes.rows.is_empty() && by_bytes.rows.len() < 100);
    let frame = encode_rdb_response(&RdbResponse::Query(by_bytes)).unwrap();
    assert!(frame.len() <= 64 * 1024);

    // Both projections exceed the 512 KiB working-memory ceiling when read in full.
    for projection in ["body", "CASE WHEN pk > 1 THEN body END"] {
        let sql = format!("SELECT {projection} FROM big ORDER BY pk");
        let err = fix
            .engine
            .execute_statement(&s, &sql, &[])
            .await
            .unwrap_err();
        assert_eq!(err.code, RdbErrorCode::OutOfMemory);

        let before = fix.engine.rows_scanned();
        let result = fix
            .engine
            .execute_statement_capped(
                &s,
                &sql,
                &[],
                Some(RdbResultCap {
                    max_rows: None,
                    max_bytes: Some(64 * 1024),
                }),
            )
            .await
            .unwrap();
        let count = result.rows.len();
        assert!(result.truncated);
        assert_eq!(result.command_tag, RdbCommandTag::Select(count as u64));
        assert_eq!(result.rows_affected, count as u64);
        assert_eq!(result.columns[0].col_type, RdbColumnType::Text);
        assert!(count > 1);
        assert_eq!(fix.engine.rows_scanned() - before, count as u64 + 1);
        assert_eq!(result.rows[0].values, [RdbValue::Null]);
        for (idx, row) in result.rows.iter().enumerate().skip(1) {
            assert_eq!(
                row.values,
                [RdbValue::Text(format!("{}:{payload}", idx + 1))]
            );
        }
        let frame = encode_rdb_response(&RdbResponse::Query(result)).unwrap();
        assert!(frame.len() <= 64 * 1024);
    }

    // The same first row fits only when a later row allows the shorter truncated flag.
    let single_row_sql = "SELECT body FROM big WHERE pk >= 2 ORDER BY pk LIMIT 1";
    let one = fix
        .engine
        .execute_statement(&s, single_row_sql, &[])
        .await
        .unwrap();
    let one_row_bytes = encode_rdb_response(&RdbResponse::Query(one)).unwrap().len();
    let cap = Some(RdbResultCap {
        max_rows: None,
        max_bytes: Some(one_row_bytes - 1),
    });
    let one = fix
        .engine
        .execute_statement_capped(&s, single_row_sql, &[], cap)
        .await
        .unwrap();
    assert!(one.truncated && one.rows.is_empty());
    let prefix = fix
        .engine
        .execute_statement_capped(
            &s,
            "SELECT body FROM big WHERE pk >= 2 ORDER BY pk",
            &[],
            cap,
        )
        .await
        .unwrap();
    assert!(prefix.truncated);
    assert_eq!(prefix.rows.len(), 1);
    assert_eq!(
        encode_rdb_response(&RdbResponse::Query(prefix))
            .unwrap()
            .len(),
        one_row_bytes - 1
    );

    for sql in [
        "SHOW server_version",
        "EXPLAIN SELECT * FROM big",
        "SELECT * FROM big",
        "SELECT * FROM big WHERE pk = 0",
    ] {
        let err = fix
            .engine
            .execute_statement_capped(
                &s,
                sql,
                &[],
                Some(RdbResultCap {
                    max_rows: None,
                    max_bytes: Some(1),
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, RdbErrorCode::OutOfMemory);
        assert!(err.message.contains("RPC response envelope"), "{err}");
    }

    // Writes (UPDATE / DELETE) are NEVER truncated even with max_rows=1, max_bytes=32.
    fix.engine
        .execute_statement(
            &s,
            "CREATE TABLE upd (id BIGINT PRIMARY KEY, n INT NOT NULL)",
            &[],
        )
        .await
        .unwrap();
    for i in 1..=10i64 {
        fix.engine
            .execute_statement(
                &s,
                "INSERT INTO upd (id, n) VALUES ($1, $2)",
                &[RdbValue::Int8(i), RdbValue::Int4(1)],
            )
            .await
            .unwrap();
    }
    let upd_res = fix
        .engine
        .execute_statement_capped(
            &s,
            "UPDATE upd SET n = 2",
            &[],
            Some(RdbResultCap {
                max_rows: Some(1),
                max_bytes: Some(32),
            }),
        )
        .await
        .unwrap();
    assert!(!upd_res.truncated);
    assert_eq!(upd_res.rows_affected, 10);
    assert_eq!(upd_res.command_tag, RdbCommandTag::Update(10));

    // Invalid result caps are rejected fail-closed.
    for bad in [
        RdbResultCap {
            max_rows: Some(0),
            max_bytes: None,
        },
        RdbResultCap {
            max_rows: Some(MAX_RDB_RESULT_CAP_ROWS + 1),
            max_bytes: None,
        },
        RdbResultCap {
            max_rows: None,
            max_bytes: Some(0),
        },
        RdbResultCap {
            max_rows: None,
            max_bytes: Some(MAX_RDB_RESULT_CAP_BYTES + 1),
        },
    ] {
        let err = fix
            .engine
            .execute_statement_capped(&s, "SELECT 1", &[], Some(bad))
            .await
            .unwrap_err();
        assert_eq!(err.code, RdbErrorCode::InvalidTextRepresentation);
    }
}

#[tokio::test]
async fn byte_cap_allows_computed_metadata_to_shrink() {
    let fix = FourShardFixture::new(RdbConfig::default(), 32 << 20);
    let s = sess();
    for sql in [
        "CREATE TABLE t (id BIGINT PRIMARY KEY)",
        "INSERT INTO t VALUES (1), (2)",
    ] {
        fix.engine.execute_statement(&s, sql, &[]).await.unwrap();
    }
    let sql = "SELECT CASE WHEN id = 1 THEN ARRAY[ARRAY[ARRAY[ARRAY[ARRAY[NULL]]]]] ELSE ARRAY[] END AS v FROM t ORDER BY id";
    let full = fix.engine.execute_statement(&s, sql, &[]).await.unwrap();
    let first = fix
        .engine
        .execute_statement(&s, &format!("{sql} LIMIT 1"), &[])
        .await
        .unwrap();
    let full_bytes = rdb_query_result_frame_bytes(&full);
    assert_eq!(full.rows.len(), 2);
    assert!(rdb_query_result_frame_bytes(&first) > full_bytes + 1);
    let cap = Some(RdbResultCap {
        max_rows: None,
        max_bytes: Some(full_bytes),
    });
    let result = fix
        .engine
        .execute_statement_capped(&s, sql, &[], cap)
        .await
        .unwrap();
    assert_eq!(result, full);
    assert!(!result.truncated);

    // Reverse the shapes so the last row grows the envelope. The scan can
    // consider that row, then restore the fitting prefix's metadata.
    let sql = "SELECT CASE WHEN id = 2 THEN ARRAY[ARRAY[ARRAY[ARRAY[ARRAY[NULL]]]]] ELSE ARRAY[] END AS v FROM t ORDER BY id";
    let first = fix
        .engine
        .execute_statement(&s, &format!("{sql} LIMIT 1"), &[])
        .await
        .unwrap();
    let result = fix
        .engine
        .execute_statement_capped(&s, sql, &[], cap)
        .await
        .unwrap();
    assert!(result.truncated);
    assert_eq!(result.rows, first.rows);
    assert_eq!(result.columns, first.columns);
    assert!(rdb_query_result_frame_bytes(&result) <= full_bytes);
}

#[tokio::test]
async fn speculative_lookahead_keeps_fitting_prefix_at_working_memory_ceiling() {
    let measure = FourShardFixture::new(RdbConfig::default(), 32 << 20);
    let s = sess();
    for sql in [
        "CREATE TABLE t (id BIGINT PRIMARY KEY)",
        "INSERT INTO t VALUES (1), (2)",
    ] {
        measure
            .engine
            .execute_statement(&s, sql, &[])
            .await
            .unwrap();
    }
    let shrink_sql = "SELECT CASE WHEN id = 1 THEN ARRAY[ARRAY[ARRAY[ARRAY[ARRAY[NULL]]]]] ELSE ARRAY[] END AS v FROM t ORDER BY id";
    let full = measure
        .engine
        .execute_statement(&s, shrink_sql, &[])
        .await
        .unwrap();
    let full_bytes = rdb_query_result_frame_bytes(&full);
    let cap = Some(RdbResultCap {
        max_rows: None,
        max_bytes: Some(full_bytes),
    });

    // Reversed shallow/deep array with tight max_query_bytes = 256:
    // row 1 (empty array) costs 88 estimated bytes and fits both budgets;
    // row 2 (5-level array) raises the estimate to 296 > 256 and exceeds full_bytes.
    // Speculative lookahead must stop and return the fitting first row with truncated = true.
    let fix = FourShardFixture::new(
        RdbConfig {
            max_query_bytes: 256,
            ..RdbConfig::default()
        },
        32 << 20,
    );
    for sql in [
        "CREATE TABLE t (id BIGINT PRIMARY KEY)",
        "INSERT INTO t VALUES (1), (2)",
    ] {
        fix.engine.execute_statement(&s, sql, &[]).await.unwrap();
    }
    let reversed_sql = "SELECT CASE WHEN id = 2 THEN ARRAY[ARRAY[ARRAY[ARRAY[ARRAY[NULL]]]]] ELSE ARRAY[] END AS v FROM t ORDER BY id";
    let first = fix
        .engine
        .execute_statement(&s, &format!("{reversed_sql} LIMIT 1"), &[])
        .await
        .unwrap();
    let result = fix
        .engine
        .execute_statement_capped(&s, reversed_sql, &[], cap)
        .await
        .unwrap();
    assert!(result.truncated);
    assert_eq!(result.rows, first.rows);
    assert_eq!(result.columns, first.columns);
    assert!(rdb_query_result_frame_bytes(&result) <= full_bytes);
}

#[tokio::test]
async fn byte_cap_and_working_memory_ceiling_interaction() {
    let measure = FourShardFixture::new(RdbConfig::default(), 32 << 20);
    let s = sess();
    for sql in [
        "CREATE TABLE t (id BIGINT PRIMARY KEY)",
        "INSERT INTO t VALUES (1), (2)",
    ] {
        measure
            .engine
            .execute_statement(&s, sql, &[])
            .await
            .unwrap();
    }
    let shrink_sql = "SELECT CASE WHEN id = 1 THEN ARRAY[ARRAY[ARRAY[ARRAY[ARRAY[NULL]]]]] ELSE ARRAY[] END AS v FROM t ORDER BY id";
    let full = measure
        .engine
        .execute_statement(&s, shrink_sql, &[])
        .await
        .unwrap();
    let full_bytes = rdb_query_result_frame_bytes(&full);
    let tight_cap = Some(RdbResultCap {
        max_rows: None,
        max_bytes: Some(full_bytes),
    });

    // 1. Multi-row tentative suffix: row 2 fits in max_query_bytes (296 <= 350) and is held
    // speculatively, then row 3 pushes memory to 504 > 350 while still exceeding full_bytes.
    // Stopping must restore the 1-row fitting prefix and its original column metadata.
    let fix_multi = FourShardFixture::new(
        RdbConfig {
            max_query_bytes: 350,
            ..RdbConfig::default()
        },
        32 << 20,
    );
    for sql in [
        "CREATE TABLE t (id BIGINT PRIMARY KEY)",
        "INSERT INTO t VALUES (1), (2), (3)",
    ] {
        fix_multi
            .engine
            .execute_statement(&s, sql, &[])
            .await
            .unwrap();
    }
    let multi_sql = "SELECT CASE WHEN id >= 2 THEN ARRAY[ARRAY[ARRAY[ARRAY[ARRAY[NULL]]]]] ELSE ARRAY[] END AS v FROM t ORDER BY id";
    let first = fix_multi
        .engine
        .execute_statement(&s, &format!("{multi_sql} LIMIT 1"), &[])
        .await
        .unwrap();
    let multi_res = fix_multi
        .engine
        .execute_statement_capped(&s, multi_sql, &[], tight_cap)
        .await
        .unwrap();
    assert!(multi_res.truncated);
    assert_eq!(multi_res.rows, first.rows);
    assert_eq!(multi_res.columns, first.columns);
    assert!(rdb_query_result_frame_bytes(&multi_res) <= full_bytes);

    // 2. When a row actually fits the byte cap (not a tentative suffix) yet crosses
    // max_query_bytes, the query still fails closed with OutOfMemory.
    let fix_tight = FourShardFixture::new(
        RdbConfig {
            max_query_bytes: 256,
            ..RdbConfig::default()
        },
        32 << 20,
    );
    for sql in [
        "CREATE TABLE t (id BIGINT PRIMARY KEY)",
        "INSERT INTO t VALUES (1), (2)",
    ] {
        fix_tight
            .engine
            .execute_statement(&s, sql, &[])
            .await
            .unwrap();
    }
    let reversed_sql = "SELECT CASE WHEN id = 2 THEN ARRAY[ARRAY[ARRAY[ARRAY[ARRAY[NULL]]]]] ELSE ARRAY[] END AS v FROM t ORDER BY id";
    let generous_cap = Some(RdbResultCap {
        max_rows: None,
        max_bytes: Some(1024),
    });
    let err = fix_tight
        .engine
        .execute_statement_capped(&s, reversed_sql, &[], generous_cap)
        .await
        .unwrap_err();
    assert_eq!(err.code, RdbErrorCode::OutOfMemory);

    // 3. When the second row shrinks metadata so both rows fit full_bytes, the fitting
    // 2-row result exceeds max_query_bytes = 256 (OOM) but succeeds at max_query_bytes = 300.
    let err = fix_tight
        .engine
        .execute_statement_capped(&s, shrink_sql, &[], tight_cap)
        .await
        .unwrap_err();
    assert_eq!(err.code, RdbErrorCode::OutOfMemory);

    let fix_enough = FourShardFixture::new(
        RdbConfig {
            max_query_bytes: 300,
            ..RdbConfig::default()
        },
        32 << 20,
    );
    for sql in [
        "CREATE TABLE t (id BIGINT PRIMARY KEY)",
        "INSERT INTO t VALUES (1), (2)",
    ] {
        fix_enough
            .engine
            .execute_statement(&s, sql, &[])
            .await
            .unwrap();
    }
    let ok = fix_enough
        .engine
        .execute_statement_capped(&s, shrink_sql, &[], tight_cap)
        .await
        .unwrap();
    assert_eq!(ok, full);
    assert!(!ok.truncated);
}

#[tokio::test]
async fn byte_capped_null_prefix_keeps_declared_bytea_type() {
    let fix = FourShardFixture::new(RdbConfig::default(), 32 << 20);
    let s = sess();
    fix.engine
        .execute_statement(
            &s,
            "CREATE TABLE t (id BIGINT PRIMARY KEY, body BYTEA)",
            &[],
        )
        .await
        .unwrap();
    fix.engine
        .execute_statement(
            &s,
            "INSERT INTO t VALUES (1, NULL), (2, $1)",
            &[RdbValue::Bytea(vec![255; 1024])],
        )
        .await
        .unwrap();

    for sql in [
        "SELECT body FROM t ORDER BY id",
        "SELECT x.body AS body FROM t AS x ORDER BY x.id",
    ] {
        let mut prefix = fix.engine.execute_statement(&s, sql, &[]).await.unwrap();
        assert_eq!(prefix.rows.len(), 2);
        prefix.rows.truncate(1);
        prefix.command_tag = RdbCommandTag::Select(1);
        prefix.rows_affected = 1;
        prefix.truncated = true;
        let max_bytes = rdb_query_result_frame_bytes(&prefix);
        let result = fix
            .engine
            .execute_statement_capped(
                &s,
                sql,
                &[],
                Some(RdbResultCap {
                    max_rows: None,
                    max_bytes: Some(max_bytes),
                }),
            )
            .await
            .unwrap();
        assert_eq!(result, prefix);
        assert_eq!(result.rows[0].values, [RdbValue::Null]);
        assert_eq!(result.columns[0].col_type, RdbColumnType::Bytea);
        assert_eq!(
            result.columns[0].type_oid,
            RdbColumnType::Bytea.pg_type_oid()
        );
    }
}

#[tokio::test]
async fn pk_order_and_seek_follow_sql_comparison_and_binding() {
    let fix = FourShardFixture::new(RdbConfig::default(), 32 << 20);
    let s = sess();
    for sql in [
        "CREATE TABLE signed_zero (a FLOAT8 NOT NULL, b BIGINT NOT NULL, PRIMARY KEY (a, b))",
        "CREATE TABLE integers (a BIGINT NOT NULL, b BIGINT NOT NULL, PRIMARY KEY (a, b))",
        "INSERT INTO integers VALUES (9007199254740992, 0), (9007199254740993, 0)",
    ] {
        fix.engine.execute_statement(&s, sql, &[]).await.unwrap();
    }
    fix.seed_rows("postgres", "signed_zero", 2, |i| {
        let row = if i == 0 {
            vec![RdbValue::Float8(-0.0), RdbValue::Int8(2)]
        } else {
            vec![RdbValue::Float8(0.0), RdbValue::Int8(1)]
        };
        (row.clone(), row)
    });
    let first = fix
        .engine
        .execute_statement(&s, "SELECT b FROM signed_zero ORDER BY a, b LIMIT 1", &[])
        .await
        .unwrap();
    assert_eq!(first.rows.len(), 1);
    assert_eq!(first.rows[0].values, [RdbValue::Int8(2)]);

    let err = fix
        .engine
        .execute_statement(
            &s,
            "SELECT x.a FROM integers AS x ORDER BY integers.a, integers.b LIMIT 1",
            &[],
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, RdbErrorCode::UndefinedColumn);
    let aliased = fix
        .engine
        .execute_statement(
            &s,
            "SELECT x.a FROM integers AS x ORDER BY x.a, x.b LIMIT 1",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(
        aliased.rows[0].values,
        [RdbValue::Int8(9_007_199_254_740_992)]
    );

    for (cmp, b) in [("<", 1), ("=", 0)] {
        let sql = format!("SELECT a FROM integers WHERE (a, b) {cmp} ($1, $2) ORDER BY a, b");
        let result = fix
            .engine
            .execute_statement(
                &s,
                &sql,
                &[RdbValue::Float8(9_007_199_254_740_992.0), RdbValue::Int8(b)],
            )
            .await
            .unwrap();
        assert_eq!(result.rows.len(), 2);
        assert_eq!(
            result.rows[0].values,
            [RdbValue::Int8(9_007_199_254_740_992)]
        );
        assert_eq!(
            result.rows[1].values,
            [RdbValue::Int8(9_007_199_254_740_993)]
        );
    }

    let grouped = fix.engine.execute_statement(
        &s,
        "SELECT (COUNT(*), 0) > (1, 0), (COUNT(*), NULL) = (2, 0) FROM integers HAVING (COUNT(*), 0) >= (2, 0)",
        &[],
    ).await.unwrap();
    assert_eq!(grouped.rows.len(), 1);
    assert_eq!(
        grouped.rows[0].values,
        [RdbValue::Bool(true), RdbValue::Null]
    );
}

#[tokio::test]
async fn result_cap_preserves_outbox_effects_and_measures_projected_values() {
    let fix = FourShardFixture::new(RdbConfig::default(), 32 << 20);
    let s = sess();
    fix.engine
        .execute_statement(
            &s,
            "CREATE TABLE wide_rows (id BIGINT PRIMARY KEY, body TEXT NOT NULL)",
            &[],
        )
        .await
        .unwrap();
    fix.seed_rows("postgres", "wide_rows", 4, |i| {
        let key = RdbValue::Int8(i as i64);
        (
            vec![key.clone()],
            vec![key, RdbValue::Text("x".repeat(8 * 1024))],
        )
    });

    let projected = fix
        .engine
        .execute_statement_capped(
            &s,
            "SELECT pg_catalog.length('x') FROM wide_rows ORDER BY id",
            &[],
            Some(RdbResultCap {
                max_rows: None,
                max_bytes: Some(1024),
            }),
        )
        .await
        .unwrap();
    assert!(!projected.truncated);
    assert_eq!(projected.columns[0].col_type, RdbColumnType::Int4);
    assert_eq!(projected.rows.len(), 4);
    assert!(
        projected
            .rows
            .iter()
            .all(|row| row.values == [RdbValue::Int4(1)])
    );
    assert!(
        encode_rdb_response(&RdbResponse::Query(projected))
            .unwrap()
            .len()
            <= 1024
    );

    let tx_id = fix
        .engine
        .begin_tx(&s, RdbIsolationLevel::ReadCommitted, false)
        .await
        .unwrap()
        .tx_id;
    let tx = RdbSessionContext {
        tx_id: Some(tx_id),
        ..s.clone()
    };
    let send = "aws_sqs.send_message('arn:aws:sqs:us-east-1:123456789012:test', id)";
    for sql in [
        format!("SELECT {send} FROM wide_rows ORDER BY id"),
        format!("SELECT id FROM wide_rows WHERE {send} = 'staged' ORDER BY id"),
    ] {
        let result = fix
            .engine
            .execute_statement_capped(
                &tx,
                &sql,
                &[],
                Some(RdbResultCap {
                    max_rows: Some(1),
                    max_bytes: None,
                }),
            )
            .await
            .unwrap();
        assert_eq!(result.rows.len(), 1);
        assert!(result.truncated);
    }
    let bodies = fix
        .engine
        .tx_manager()
        .with_tx_mut(tx_id, |state| {
            Ok(state
                .outbox
                .iter()
                .map(|msg| msg.body.clone())
                .collect::<Vec<_>>())
        })
        .unwrap();
    assert_eq!(bodies, ["0", "1", "2", "3", "0", "1", "2", "3"]);
    fix.engine.rollback_tx(&s, tx_id).await.unwrap();
    let db = fix
        .engine
        .catalog()
        .require_database("default", "postgres")
        .unwrap();
    assert!(
        rdb::mvcc::list_persisted_outbox(&fix.store_for_db(db.db_id))
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn undersized_result_envelope_discards_select_outbox_before_publication() {
    let fix = FourShardFixture::new(RdbConfig::default(), 32 << 20);
    let s = sess();
    fix.engine
        .execute_statement(&s, "CREATE TABLE effects (id BIGINT PRIMARY KEY)", &[])
        .await
        .unwrap();
    fix.seed_rows("postgres", "effects", 4, |i| {
        let id = RdbValue::Int8(i as i64);
        (vec![id.clone()], vec![id])
    });
    let sql = "SELECT aws_sqs.send_message('arn:aws:sqs:us-east-1:123456789012:test', id) FROM effects ORDER BY id";
    let cap = Some(RdbResultCap {
        max_rows: None,
        max_bytes: Some(1),
    });

    let err = fix
        .engine
        .execute_statement_capped(&s, sql, &[], cap)
        .await
        .unwrap_err();
    assert_eq!(err.code, RdbErrorCode::OutOfMemory);
    assert!(err.message.contains("RPC response envelope"));
    assert_eq!(fix.sqs.sent.load(Ordering::Relaxed), 0);

    let tx_id = fix
        .engine
        .begin_tx(&s, RdbIsolationLevel::ReadCommitted, false)
        .await
        .unwrap()
        .tx_id;
    let tx = RdbSessionContext {
        tx_id: Some(tx_id),
        ..s.clone()
    };
    let err = fix
        .engine
        .execute_statement_capped(&tx, sql, &[], cap)
        .await
        .unwrap_err();
    assert_eq!(err.code, RdbErrorCode::OutOfMemory);
    assert!(err.message.contains("RPC response envelope"));
    let staged = fix
        .engine
        .tx_manager()
        .with_tx_mut(tx_id, |state| Ok(state.outbox.len()))
        .unwrap();
    assert_eq!(staged, 0);

    fix.engine.commit_tx(&tx, tx_id).await.unwrap();
    assert_eq!(fix.sqs.sent.load(Ordering::Relaxed), 0);
    let db = fix
        .engine
        .catalog()
        .require_database("default", "postgres")
        .unwrap();
    assert!(
        rdb::mvcc::list_persisted_outbox(&fix.store_for_db(db.db_id))
            .unwrap()
            .is_empty()
    );

    fix.engine.execute_statement(&s, sql, &[]).await.unwrap();
    assert_eq!(fix.sqs.sent.load(Ordering::Relaxed), 4);
}
