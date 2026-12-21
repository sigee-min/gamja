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

use crate::support::{FourShardRouter, new_platform_client, open_store};
use contracts::{
    rdb::{
        MAX_RDB_RESULT_CAP_BYTES, MAX_RDB_RESULT_CAP_ROWS, MAX_RDB_WIRE_FRAME_BYTES, RdbColumnType,
        RdbCommandTag, RdbErrorCode, RdbPort, RdbResponse, RdbResultCap, RdbSessionContext,
        RdbValue, encode_rdb_response,
    },
    slab::SlabPort,
    sqs::SqsPort,
};
use contracts_test_support::{MemSlab, RecordingSqs};
use rdb::{
    RdbConfig, RdbEngine, RdbStoreRouter, shard_key_for_database,
    storage::{
        keys::{encode_order_key, table_row_key},
        tuple::encode_tuple,
    },
};
use std::{path::PathBuf, sync::Arc, time::Duration};
use volume::{KvOp, Store};

struct FourShardFixture {
    _dir: tempfile::TempDir,
    shard_paths: Vec<PathBuf>,
    cat_path: PathBuf,
    stores: Vec<Arc<Store>>,
    slab: Arc<MemSlab>,
    cat_slab: Arc<MemSlab>,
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
        let (slab, cat_slab) = (Arc::new(MemSlab::default()), Arc::new(MemSlab::default()));
        let sqs = Arc::new(RecordingSqs::with_lookup(
            "https://sqs.us-east-1.gamja.local",
        ));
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
        cat_path: &std::path::Path,
        create_bytes: Option<u64>,
        slab: &Arc<MemSlab>,
        cat_slab: &Arc<MemSlab>,
        sqs: &Arc<RecordingSqs>,
        config: RdbConfig,
    ) -> (Vec<Arc<Store>>, Arc<RdbEngine>) {
        let (create, sz) = (create_bytes.is_some(), create_bytes.unwrap_or(0));
        let stores: Vec<_> = shard_paths
            .iter()
            .map(|p| open_store(p, sz, create))
            .collect();
        let cat_store = open_store(cat_path, 32 << 20, create);
        let router: Arc<dyn RdbStoreRouter> = Arc::new(FourShardRouter {
            stores: stores.clone(),
        });
        let engine = RdbEngine::open(
            router,
            Arc::clone(slab) as Arc<dyn SlabPort>,
            new_platform_client(&cat_store, cat_slab),
            Some(Arc::clone(sqs) as Arc<dyn SqsPort>),
            config,
        )
        .unwrap();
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
        drop((engine, stores));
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

    // #3757: only exact normalized pg_catalog qualifies for streaming caps.
    let cap_one = Some(RdbResultCap {
        max_rows: Some(1),
        max_bytes: None,
    });
    for (proj, want) in [
        (true, RdbValue::Text("ok".into())),
        (false, RdbValue::Int8(1)),
    ] {
        for (schema, ok) in [
            (r#""PG_CATALOG""#, false),
            ("missing_schema", false),
            ("PG_CATALOG", true),
            (r#""pg_catalog""#, true),
        ] {
            let sql = if proj {
                format!(
                    "SELECT CASE WHEN pk = 1 THEN 'ok' ELSE {schema}.lower('Ab') END FROM big WHERE pk <= 3 ORDER BY pk"
                )
            } else {
                format!(
                    "SELECT pk FROM big WHERE pk <= 3 AND CASE WHEN pk <= 2 THEN true ELSE {schema}.lower('Ab') = 'ab' END ORDER BY pk"
                )
            };
            let t0 = fix.engine.rows_scanned();
            let got = fix
                .engine
                .execute_statement_capped(&s, &sql, &[], cap_one)
                .await;
            let sc = fix.engine.rows_scanned() - t0;
            if ok {
                let r = got.unwrap();
                assert!(r.truncated && r.rows.len() == 1 && sc == 2, "{sql}: {sc}");
                assert_eq!(r.rows[0].values, std::slice::from_ref(&want), "{sql}");
            } else {
                let u0 = fix.engine.rows_scanned();
                let u = fix
                    .engine
                    .execute_statement(&s, &sql, &[])
                    .await
                    .unwrap_err();
                let usc = fix.engine.rows_scanned() - u0;
                assert_eq!(u.sqlstate(), "42883", "uncapped {sql}");
                assert_eq!(
                    got.as_ref().map_err(|e| e.sqlstate()),
                    Err("42883"),
                    "{sql}: sc={sc} got={got:?}"
                );
                assert_eq!((sc, usc), (3, 3), "{sql}");
            }
        }
    }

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

    // #3179: bind SELECT projections before row evaluation (empty, populated, filtered, capped).
    let (mut ro, cap) = (
        sess(),
        Some(RdbResultCap {
            max_rows: Some(1),
            max_bytes: Some(1),
        }),
    );
    ro.read_only = true;
    let run = async |ctx, sql, rc| fix.engine.execute_statement_capped(ctx, sql, &[], rc).await;
    run(&s, "CREATE TABLE good_t (id INT PRIMARY KEY)", None)
        .await
        .unwrap();
    for pop in [false, true] {
        if pop {
            run(&s, "INSERT INTO good_t VALUES (1)", None)
                .await
                .unwrap();
        }
        for sql in [
            "SELECT bad_a FROM good_t",
            "SELECT good_t.bad_a FROM good_t",
            "SELECT good_t.id FROM good_t AS g",
            "SELECT COALESCE(id, bad_a) FROM good_t",
            "SELECT CASE WHEN true THEN id ELSE bad_a END FROM good_t",
            "SELECT bad_a FROM good_t WHERE id = 999",
            "SELECT bad_a FROM good_t LIMIT 0",
            "SELECT nextval('s'), bad_a FROM good_t",
            r#"SELECT id FROM good_t WHERE "ID" = 999"#,
            r#"SELECT id FROM good_t WHERE "ID" = 1"#,
            r#"SELECT id FROM good_t AS g WHERE "G".id = 999"#,
            r#"SELECT id FROM good_t WHERE "ID" = 999 LIMIT 0"#,
            r#"SELECT id FROM good_t WHERE id = 1 AND id = 2 AND "ID" = 999"#,
        ] {
            for (ctx, rc) in [(&ro, None), (&s, cap)] {
                assert_eq!(
                    run(ctx, sql, rc).await.unwrap_err().code,
                    RdbErrorCode::UndefinedColumn,
                    "{sql}"
                );
            }
        }
    }
    let (e, sqs_before) = (&fix.engine, fix.sqs.messages().len());
    for q in [
        r#"CREATE TABLE q_t ("ID" INT PRIMARY KEY)"#,
        "INSERT INTO q_t VALUES (1)",
    ] {
        run(&s, q, None).await.unwrap();
    }
    for (sql, want_pk) in [
        ("SELECT id FROM good_t WHERE ID = 1", true),
        (r#"SELECT "ID" FROM q_t WHERE "ID" = 1"#, true),
        (r#"SELECT "G".id FROM good_t AS "G" WHERE "G".id = 1"#, true),
        (r#"SELECT id FROM good_t WHERE "ID" = 999"#, false),
        (r#"SELECT id FROM good_t AS g WHERE "G".id = 999"#, false),
        (
            "SELECT a.id FROM good_t AS a LEFT JOIN good_t AS b ON a.id = B.ID",
            true,
        ),
        (
            r#"SELECT a.id FROM good_t AS a LEFT JOIN good_t AS b ON a.id = b."ID""#,
            false,
        ),
    ] {
        let ex = format!("EXPLAIN {sql}");
        let rows = e.execute_statement(&ro, &ex, &[]).await.unwrap().rows;
        assert_eq!(format!("{rows:?}").contains("PkPoint"), want_pk, "{sql}");
        let got = run(&ro, sql, None).await.map(|r| r.rows);
        assert_eq!(
            got.ok().map(|r| r[0].values.clone()),
            want_pk.then(|| vec![RdbValue::Int4(1)]),
            "{sql}"
        );
    }
    // #3560: bind quoted SQL expression names before CTEs, joins, residual WHERE, and conditional DML.
    for sql in [
        r#"WITH c AS (SELECT 1 AS id WHERE false) SELECT id FROM c WHERE "ID" = 1"#,
        r#"WITH c AS (SELECT 1 AS id) SELECT id FROM c WHERE "ID" = 1"#,
        r#"SELECT a.id FROM good_t AS a JOIN good_t AS b ON a.id = b.id WHERE a.id = 999 AND b."ID" = 1"#,
        r#"WITH e AS (SELECT 1 AS id WHERE false) SELECT e.id FROM e JOIN good_t AS b ON e.id = b."ID""#,
        r#"WITH e AS (SELECT 1 AS id WHERE false) SELECT e.id FROM e JOIN good_t AS b ON e.id = c.id JOIN good_t AS c ON b.id = c.id"#,
        r#"WITH c AS (SELECT 2 AS id) SELECT c.id FROM c LEFT JOIN good_t AS b ON c.id = b.id AND b."ID" = 1"#,
        r#"WITH c AS (SELECT 2 AS id) SELECT c.id FROM c LEFT JOIN good_t AS b ON c.id = b."ID""#,
        r#"WITH c AS (SELECT 2 AS id) SELECT c.id FROM c LEFT JOIN good_t AS b ON aws_sqs.send_message('https://sqs.us-east-1.gamja.local/q', 'x') = 'staged' AND c.id = b."ID""#,
        r#"SELECT oid FROM pg_class WHERE aws_sqs.send_message('https://sqs.us-east-1.gamja.local/q', 'x') = 'staged' AND "OID" = 1"#,
    ] {
        for (ctx, rc) in [(&ro, None), (&s, cap)] {
            assert_eq!(
                run(ctx, sql, rc).await.unwrap_err().code,
                RdbErrorCode::UndefinedColumn,
                "{sql}"
            );
        }
    }
    for sql in [
        r#"DELETE FROM good_t WHERE id = 999 AND "ID" = 1"#,
        r#"DELETE FROM good_t WHERE id = 999 AND aws_sqs.send_message('https://sqs.us-east-1.gamja.local/q', 'x') = 'staged' AND "ID" = 1"#,
        r#"UPDATE good_t SET id = "ID" WHERE id = 999"#,
        r#"UPDATE good_t SET id = "GOOD_T".id WHERE id = 999"#,
        r#"UPDATE good_t SET id = excluded.id WHERE id = 999"#,
        r#"INSERT INTO good_t VALUES (2) ON CONFLICT (id) DO UPDATE SET id = "EXCLUDED".id"#,
        r#"INSERT INTO good_t VALUES (1) ON CONFLICT (id) DO UPDATE SET id = "EXCLUDED".id"#,
        r#"INSERT INTO good_t VALUES (2) ON CONFLICT (id) DO UPDATE SET id = "ID""#,
    ] {
        assert_eq!(
            run(&s, sql, None).await.unwrap_err().code,
            RdbErrorCode::UndefinedColumn,
            "{sql}"
        );
    }
    for (sql, want) in [
        (
            "WITH c AS (SELECT 1 AS id) SELECT id FROM c WHERE ID = 1",
            1,
        ),
        ("DELETE FROM good_t WHERE id = 999 AND ID = 1", 0),
        ("UPDATE good_t SET ID = GOOD_T.ID WHERE id = 999", 0),
        (
            "INSERT INTO good_t VALUES (1) ON CONFLICT (id) DO UPDATE SET ID = EXCLUDED.ID",
            1,
        ),
    ] {
        assert_eq!(
            run(&s, sql, None).await.unwrap().rows_affected,
            want,
            "{sql}"
        );
    }
    assert_eq!(
        run(&ro, "SELECT id FROM good_t", None)
            .await
            .unwrap()
            .rows
            .into_iter()
            .map(|r| r.values)
            .collect::<Vec<_>>(),
        vec![vec![RdbValue::Int4(1)]]
    );
    assert_eq!(fix.sqs.messages().len(), sqs_before);
    for (sql, want) in [
        (
            "SELECT g.*, 1 AS one FROM good_t AS g WHERE id = 999",
            &[("id", RdbColumnType::Int4), ("one", RdbColumnType::Int8)][..],
        ),
        (
            "SELECT g.id AS renamed, nextval('s') AS n FROM good_t AS g WHERE id = 999",
            &[("renamed", RdbColumnType::Int4), ("n", RdbColumnType::Text)][..],
        ),
        (
            "SELECT length(NULL) FROM good_t WHERE id = 999",
            &[("length", RdbColumnType::Int4)][..],
        ),
        (
            "SELECT 1 + 2 FROM good_t WHERE id = 999",
            &[("?column?", RdbColumnType::Int8)][..],
        ),
    ] {
        let res = run(&ro, sql, None).await.unwrap();
        let desc = fix.engine.describe_statement(&ro, sql, &[]).await.unwrap();
        let got: Vec<_> = res
            .columns
            .iter()
            .map(|c| (c.name.as_str(), c.col_type.clone()))
            .collect();
        let dgot: Vec<_> = desc
            .columns
            .iter()
            .map(|c| (c.name.as_str(), c.col_type.clone()))
            .collect();
        assert!(
            res.rows.is_empty() && got == want && dgot == want,
            "{sql}: {got:?} / {dgot:?}"
        );
    }
    use {RdbColumnType as T, RdbValue as V};
    let e = &fix.engine;
    let q0 = "SELECT $1 FROM good_t WHERE id = 999";
    let q1 = "SELECT $1 FROM good_t WHERE id = 1";
    let c0 = "SELECT CASE WHEN TRUE THEN 1::int4 ELSE 2::int8 END";
    let c1 = "SELECT CASE WHEN FALSE THEN 1::int4 ELSE 2::int8 END";
    let cap = Some(RdbResultCap {
        max_rows: Some(10),
        max_bytes: None,
    });
    for (sql, oids, ps, rc, wt, wr) in [
        (q0, &[23][..], &[V::Null][..], None, T::Int4, None),
        (q0, &[23][..], &[V::Null][..], cap, T::Int4, None),
        (q1, &[23][..], &[V::Null][..], None, T::Int4, Some(V::Null)),
        (
            q1,
            &[23][..],
            &[V::Int4(7)][..],
            None,
            T::Int4,
            Some(V::Int4(7)),
        ),
        (c0, &[][..], &[][..], None, T::Int8, Some(V::Int8(1))),
        (c1, &[][..], &[][..], None, T::Int8, Some(V::Int8(2))),
    ] {
        let d = e.describe_statement(&ro, sql, oids).await.unwrap();
        let r = e
            .execute_statement_typed(&ro, sql, ps, oids, rc)
            .await
            .unwrap();
        assert_eq!(
            (&d.columns[0].col_type, &r.columns[0].col_type),
            (&wt, &wt),
            "{sql}"
        );
        assert_eq!(
            r.rows.into_iter().map(|r| r.values).collect::<Vec<_>>(),
            wr.into_iter().map(|v| vec![v]).collect::<Vec<_>>(),
            "{sql}"
        );
    }
    let bad = "SELECT CASE WHEN TRUE THEN 1::int4 ELSE 'x'::text END";
    let de = e.describe_statement(&ro, bad, &[]).await.unwrap_err();
    let ee = e.execute_statement(&ro, bad, &[]).await.unwrap_err();
    assert_eq!((de.sqlstate(), ee.sqlstate()), ("42804", "42804"));

    // #3676: Describe shares SELECT GROUP BY / HAVING / ORDER BY binding with Execute.
    let sqs0 = fix.sqs.messages().len();
    for (want, sqls) in [
        ("42703", [
            "SELECT COUNT(*) FROM good_t GROUP BY missing",
            "SELECT COUNT(*) FROM good_t HAVING missing > 0",
            "SELECT COUNT(*) FROM good_t ORDER BY missing",
            "SELECT COUNT(*) FROM good_t ORDER BY missing + 1",
            "SELECT id FROM good_t WHERE 1 = 0 ORDER BY missing_col",
            "SELECT id FROM good_t GROUP BY id HAVING 1 = 0 ORDER BY missing_col",
            "SELECT id FROM good_t GROUP BY id ORDER BY 1/0, missing_col",
            "SELECT COUNT(*) FROM good_t WHERE FALSE GROUP BY id HAVING missing > 0",
            "WITH a AS (WITH b AS (SELECT COUNT(*) FROM good_t GROUP BY missing) SELECT * FROM b) SELECT * FROM a",
            "SELECT COUNT(*), aws_sqs.send_message('https://sqs.us-east-1.gamja.local/q', 'x') FROM good_t GROUP BY missing",
        ].as_slice()),
        ("42803", ["SELECT id, COUNT(*) FROM good_t", "SELECT COUNT(*) FROM good_t HAVING id > 0"].as_slice()),
        ("42883", [
            "SELECT SUM(COUNT(*)) FROM good_t",
            "SELECT COUNT(*) FROM good_t WHERE FALSE GROUP BY id HAVING SUM(COUNT(*)) > 0",
            "SELECT COUNT(*) FROM good_t WHERE FALSE ORDER BY SUM(COUNT(*))",
        ].as_slice()),
        ("42601", [
            "SELECT COUNT(*) FROM good_t GROUP BY 99",
            "SELECT COUNT(*) FROM good_t ORDER BY 99",
            "SELECT COUNT(*) FROM good_t GROUP BY COUNT(*)",
        ].as_slice()),
    ] {
        for &sql in sqls {
            let de = e.describe_statement(&ro, sql, &[]).await.unwrap_err();
            let ee = e.execute_statement(&ro, sql, &[]).await.unwrap_err();
            assert_eq!((de.sqlstate(), ee.sqlstate()), (want, want), "{sql}");
        }
    }
    for (sql, oids, ps, wt, wr) in [
        (
            "SELECT id AS k, COUNT(*) AS n FROM good_t GROUP BY 1 ORDER BY n DESC, k",
            &[][..],
            &[][..],
            &[T::Int4, T::Int8][..],
            vec![vec![V::Int4(1), V::Int8(1)]],
        ),
        (
            "SELECT id AS k, COUNT(*) AS n FROM good_t WHERE id = $1 GROUP BY id HAVING COUNT(*) >= $2 ORDER BY 2, 1",
            &[23, 20],
            &[V::Int4(1), V::Int8(1)],
            &[T::Int4, T::Int8],
            vec![vec![V::Int4(1), V::Int8(1)]],
        ),
        (
            "SELECT id AS k FROM good_t WHERE FALSE ORDER BY k",
            &[],
            &[],
            &[T::Int4],
            vec![],
        ),
        (
            "WITH c AS (SELECT id FROM good_t) SELECT id + 1 AS k, COUNT(*) AS n FROM c GROUP BY id + 1 HAVING COUNT(*) = 1 ORDER BY (id + 1) * 2",
            &[],
            &[],
            &[T::Int8, T::Int8],
            vec![vec![V::Int8(2), V::Int8(1)]],
        ),
    ] {
        let d = e.describe_statement(&ro, sql, oids).await.unwrap();
        let r = e
            .execute_statement_typed(&ro, sql, ps, oids, None)
            .await
            .unwrap();
        let dt: Vec<_> = d.columns.iter().map(|c| c.col_type.clone()).collect();
        let rt: Vec<_> = r.columns.iter().map(|c| c.col_type.clone()).collect();
        let got: Vec<_> = r.rows.into_iter().map(|r| r.values).collect();
        assert_eq!(
            (d.param_oids.as_slice(), dt.as_slice(), rt.as_slice(), got),
            (oids, wt, wt, wr),
            "{sql}"
        );
    }
    assert_eq!(fix.sqs.messages().len(), sqs0);

    // #3302/#3315: EXPLAIN validates lexical WITH scopes and joined relations in order.
    let e = &fix.engine;
    for sql in [
        "CREATE TABLE ju (id INT PRIMARY KEY, v INT, r INT)",
        "CREATE INDEX ju_v ON ju (v)",
        "INSERT INTO ju VALUES (1, 2, 3)",
    ] {
        e.execute_statement(&s, sql, &[]).await.unwrap();
    }
    let (seq0, sqs0) = (e.current_commit_seq(), fix.sqs.messages().len());
    for (state, sqls) in [
        (
            "42P01",
            [
                "SELECT * FROM good_t JOIN absent ON good_t.id = absent.id",
                "SELECT * FROM good_t, absent",
                "SELECT * FROM good_t JOIN a1 ON id = a1.id JOIN a2 ON id = a2.id",
                "WITH q AS (SELECT 1) SELECT * FROM q JOIN absent ON 1 = 1",
                "SELECT * FROM pg_class JOIN absent ON oid = id",
                "SELECT * FROM good_t JOIN public.pg_class ON id = oid",
                "WITH q AS (SELECT * FROM absent_source) SELECT * FROM q",
                "WITH q AS (SELECT * FROM absent_source) SELECT 1",
                "WITH first_q AS (SELECT * FROM later_q), later_q AS (SELECT 1 AS n) SELECT * FROM first_q",
                "WITH q AS (SELECT * FROM q) SELECT * FROM q",
                "WITH q AS (SELECT 1 AS n) SELECT * FROM public.q",
                "WITH r AS (WITH inner_only AS (SELECT 1 AS n) SELECT n FROM inner_only) SELECT n FROM inner_only",
            ]
            .as_slice(),
        ),
        (
            "42712",
            [
                "WITH q AS (SELECT 1 AS n), q AS (SELECT 2 AS n) SELECT n FROM q",
                "WITH q AS (SELECT 1), q AS (SELECT 2) SELECT 1",
                "WITH r AS (WITH q AS (SELECT 1 / 0 AS n), Q AS (SELECT 2 AS n) SELECT n FROM q) SELECT n FROM r",
            ]
            .as_slice(),
        ),
        (
            "0A000",
            [
                "WITH q AS (SELECT 1 AS n) SELECT * FROM q AS OF SYSTEM TIME 1",
                "WITH q AS (SELECT * FROM pg_class AS OF SYSTEM TIME 1) SELECT * FROM q",
                "SELECT relname FROM pg_catalog.pg_class FOR UPDATE",
                "SELECT DISTINCT id FROM good_t FOR SHARE",
                "WITH r AS (WITH q AS (SELECT relname FROM pg_catalog.pg_class FOR UPDATE) SELECT * FROM q) SELECT * FROM r",
                "WITH r AS (WITH q AS (SELECT DISTINCT id FROM good_t FOR SHARE) SELECT * FROM q) SELECT * FROM r",
                "WITH q AS (SELECT id FROM good_t) SELECT * FROM q FOR UPDATE",
                "SELECT * FROM good_t JOIN pg_catalog.pg_class ON id = oid FOR UPDATE",
                "SELECT * FROM good_t LEFT JOIN ju ON good_t.id = ju.id FOR UPDATE",
                "SELECT DISTINCT 1 FOR UPDATE",
            ]
            .as_slice(),
        ),
    ] {
        for &sql in sqls {
            let sel = e.execute_statement(&s, sql, &[]).await.unwrap_err();
            let esql = format!("EXPLAIN {sql}");
            let err = e.execute_statement(&s, &esql, &[]).await.unwrap_err();
            assert_eq!(err.sqlstate(), state, "{sql}");
            assert_eq!(err.message, sel.message, "{sql}");
        }
    }
    let div_zero = "WITH q AS (SELECT 1 AS n), r AS (WITH q AS (SELECT 1 / 0 AS n) SELECT n FROM q) SELECT n FROM r";
    let sel_err = e.execute_statement(&s, div_zero, &[]).await.unwrap_err();
    assert_eq!(sel_err.sqlstate(), "22012");
    for (sql, want) in [
        (
            "SELECT aws_sqs.send_message('https://sqs.us-east-1.gamja.local/q', 'b') FROM good_t JOIN ju ON good_t.id = ju.id",
            "StreamingSeqScan on good_t INNER JOIN PkPoint on ju",
        ),
        (
            "SELECT * FROM good_t JOIN ju ON good_t.id = ju.v",
            "INNER JOIN BTreeIndexPoint(",
        ),
        (
            "SELECT * FROM good_t JOIN ju ON good_t.id = ju.r",
            "INNER JOIN StreamingSeqScan on ju",
        ),
        (
            "SELECT * FROM good_t AS a LEFT JOIN ju AS b ON a.id = b.id WHERE a.id = 1",
            "PkPoint on good_t AS a LEFT JOIN PkPoint on ju AS b",
        ),
        (
            "SELECT * FROM good_t AS a JOIN ju AS b ON a.id = ju.id",
            "INNER JOIN StreamingSeqScan on ju AS b",
        ),
        (
            "SELECT * FROM good_t AS a, ju AS b WHERE a.id = 1",
            "PkPoint on good_t AS a CROSS JOIN StreamingSeqScan on ju AS b",
        ),
        (
            "SELECT * FROM good_t RIGHT JOIN ju ON good_t.id = ju.id WHERE good_t.id = 1",
            "StreamingSeqScan on good_t RIGHT JOIN StreamingSeqScan on ju",
        ),
        (
            "SELECT * FROM good_t JOIN ju ON good_t.id = ju.id RIGHT JOIN good_t AS c ON ju.id = c.id WHERE good_t.id = 1",
            "StreamingSeqScan on good_t INNER JOIN PkPoint on ju RIGHT JOIN StreamingSeqScan on good_t AS c",
        ),
        (
            "WITH ju AS (SELECT 1 AS id) SELECT * FROM good_t JOIN ju ON good_t.id = ju.id",
            "INNER JOIN CTE on ju",
        ),
        (
            "WITH ju AS (SELECT 1 AS id) SELECT * FROM good_t JOIN public.ju ON good_t.id = ju.id",
            "INNER JOIN PkPoint on ju",
        ),
        (
            "WITH q AS (SELECT 1 AS n), r AS (WITH q AS (SELECT n + 10 AS n FROM q) SELECT n FROM q) SELECT q.n, r.n FROM q CROSS JOIN r",
            "CTE on q CROSS JOIN CTE on r",
        ),
        (
            "WITH r AS (WITH a AS (SELECT 3 AS n), b AS (SELECT n + 1 AS n FROM a) SELECT n FROM b) SELECT n FROM r",
            "GamjaRdbPlan: Select(",
        ),
        (div_zero, "GamjaRdbPlan: Select("),
        (
            "SELECT * FROM good_t JOIN pg_class ON good_t.id = pg_class.oid",
            "INNER JOIN Virtual on pg_class",
        ),
    ] {
        let esql = format!("EXPLAIN {sql}");
        let res = e.execute_statement(&s, &esql, &[]).await.unwrap();
        let RdbValue::Text(plan) = &res.rows[0].values[0] else {
            panic!()
        };
        assert!(plan.contains(want), "EXPLAIN {sql}: {plan}");
    }
    let tx1 = e
        .begin_tx(&s, contracts::rdb::RdbIsolationLevel::ReadCommitted, false)
        .await
        .unwrap();
    let mut s1 = s.clone();
    s1.tx_id = Some(tx1.tx_id);
    let lock_plan = e
        .execute_statement(
            &s1,
            "EXPLAIN SELECT id FROM ju WHERE id = 1 FOR UPDATE",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(
        lock_plan.rows[0].values,
        [RdbValue::Text("GamjaRdbPlan: PkPoint on ju".into())]
    );
    assert_eq!(
        (e.current_commit_seq(), fix.sqs.messages().len()),
        (seq0, sqs0)
    );
    assert_eq!(
        e.execute_statement(&s, "UPDATE ju SET v = 9 WHERE id = 1", &[])
            .await
            .unwrap()
            .rows_affected,
        1
    );
    e.rollback_tx(&s1, tx1.tx_id).await.unwrap();
    assert_eq!(
        e.execute_statement(&s, "SELECT id FROM good_t", &[])
            .await
            .unwrap()
            .rows
            .len(),
        1
    );

    // #3371, #3386: reject conflicting/duplicate PK and column declarations before publishing metadata.
    let db = e.catalog().require_database("default", "postgres").unwrap();
    let idx0 = e.catalog().list_indexes(db.db_id).unwrap().len();
    for (want, sql) in [
        (
            "42P16",
            "CREATE TABLE pkt (a INT PRIMARY KEY, b INT UNIQUE, PRIMARY KEY (b))",
        ),
        (
            "42P16",
            "CREATE TABLE pkt (a INT PRIMARY KEY, b INT PRIMARY KEY)",
        ),
        (
            "42P16",
            "CREATE TABLE pkt (a INT, b INT, PRIMARY KEY (a), PRIMARY KEY (b))",
        ),
        ("42P16", "CREATE TABLE pkt (a INT PRIMARY KEY PRIMARY KEY)"),
        (
            "42701",
            "CREATE TABLE pkt (a INT, b INT, PRIMARY KEY (a, A))",
        ),
        ("42701", "CREATE TABLE pkt (a INT, a TEXT)"),
        ("42701", "CREATE TABLE pkt (a INT, A TEXT)"),
        ("42701", r#"CREATE TABLE pkt ("a" INT, "A" TEXT)"#),
        (
            "42703",
            "CREATE TABLE pkt (a INT, b INT, PRIMARY KEY (missing))",
        ),
        ("42703", r#"CREATE TABLE pkt ("ID" INT, PRIMARY KEY (id))"#),
        ("42703", r#"CREATE TABLE pkt (id INT, PRIMARY KEY ("ID"))"#),
        (
            "42703",
            r#"CREATE TABLE pkt (a INT, "B" INT, PRIMARY KEY (a, b))"#,
        ),
        (
            "42703",
            r#"CREATE TABLE pkt ("A" INT, b INT, PRIMARY KEY ("A", "B"))"#,
        ),
        ("42703", r#"CREATE TABLE pkt ("ID" INT, UNIQUE (id))"#),
        ("42703", r#"CREATE TABLE pkt (id INT, UNIQUE ("ID"))"#),
        (
            "42703",
            r#"CREATE TABLE pkt (a INT, "B" INT, UNIQUE (a, b))"#,
        ),
        (
            "42703",
            r#"CREATE TABLE pkt ("A" INT, b INT, UNIQUE ("A", "B"))"#,
        ),
    ] {
        let got = e.execute_statement(&s, sql, &[]).await.unwrap_err();
        assert_eq!(got.sqlstate(), want, "{sql}");
        let cat = e.catalog();
        assert!(cat.get_table(db.db_id, "public", "pkt").unwrap().is_none());
        assert_eq!(cat.list_indexes(db.db_id).unwrap().len(), idx0);
    }
    for sql in [
        "CREATE TABLE pkt (a INT, b INT, c INT UNIQUE, PRIMARY KEY (b, a))",
        "CREATE TABLE IF NOT EXISTS pkt (a INT PRIMARY KEY, b INT PRIMARY KEY)",
        "INSERT INTO pkt VALUES (1, 10, 100), (2, 10, 101), (1, 20, 102)",
        r#"CREATE TABLE pkq ("B" INT, a INT, "U" INT, PRIMARY KEY ("B", A), UNIQUE ("U", a))"#,
        "INSERT INTO pkq VALUES (10, 1, 100)",
    ] {
        e.execute_statement(&s, sql, &[]).await.unwrap();
    }
    let pkq0 = e
        .catalog()
        .get_table(db.db_id, "public", "pkq")
        .unwrap()
        .unwrap();
    for sql in [
        "ALTER TABLE pkq ADD CONSTRAINT uq_bad UNIQUE (u)",
        r#"ALTER TABLE pkq ADD CONSTRAINT uq_bad UNIQUE ("A")"#,
        "ALTER TABLE pkq ADD CONSTRAINT uq_bad UNIQUE (u, a)",
        r#"ALTER TABLE pkq ADD CONSTRAINT uq_bad UNIQUE ("U", "A")"#,
    ] {
        let got = e.execute_statement(&s, sql, &[]).await.unwrap_err();
        assert_eq!(got.sqlstate(), "42703", "{sql}");
        let cat = e.catalog();
        let cur = cat.get_table(db.db_id, "public", "pkq").unwrap().unwrap();
        assert_eq!(cur.constraints, pkq0.constraints, "{sql}");
        assert_eq!(
            cat.list_indexes_for_table(db.db_id, cur.table_oid)
                .unwrap()
                .len(),
            1,
            "{sql}"
        );
    }
    e.execute_statement(
        &s,
        r#"ALTER TABLE pkq ADD CONSTRAINT uq_ok UNIQUE (A, "U")"#,
        &[],
    )
    .await
    .unwrap();
    for (want, sql) in [
        ("42P07", "CREATE TABLE pkt (a INT)"),
        ("23505", "INSERT INTO pkt VALUES (1, 10, 103)"),
        ("23505", "INSERT INTO pkt VALUES (3, 10, 100)"),
        ("23502", "INSERT INTO pkt VALUES (NULL, 10, 103)"),
        ("23502", "INSERT INTO pkt VALUES (3, NULL, 103)"),
    ] {
        let got = e.execute_statement(&s, sql, &[]).await.unwrap_err();
        assert_eq!(got.sqlstate(), want, "{sql}");
    }
    let fix = fix.restart(RdbConfig::default());
    let (e, cat) = (&fix.engine, fix.engine.catalog());
    let tbl = cat.get_table(db.db_id, "public", "pkt").unwrap().unwrap();
    assert_eq!(tbl.primary_key_cols, [1, 0]);
    let flags: Vec<_> = tbl
        .columns
        .iter()
        .map(|c| (c.is_primary_key, c.nullable, c.is_unique))
        .collect();
    assert_eq!(
        flags,
        [
            (true, false, false),
            (true, false, false),
            (false, true, true)
        ]
    );
    assert_eq!(
        cat.list_indexes_for_table(db.db_id, tbl.table_oid)
            .unwrap()
            .len(),
        1
    );
    let dup = e
        .execute_statement(&s, "INSERT INTO pkt VALUES (1, 10, 104)", &[])
        .await;
    assert_eq!(dup.unwrap_err().sqlstate(), "23505");
    let rows = e
        .execute_statement(&s, "SELECT a, b FROM pkt ORDER BY b, a", &[])
        .await
        .unwrap()
        .rows;
    let got: Vec<_> = rows
        .iter()
        .map(|r| (int8(&r.values[0]), int8(&r.values[1])))
        .collect();
    assert_eq!(got, [(1, 10), (2, 10), (1, 20)]);
    let pkq = cat.get_table(db.db_id, "public", "pkq").unwrap().unwrap();
    assert_eq!(pkq.primary_key_cols, [0, 1]);
    let pkq_ix: Vec<_> = cat
        .list_indexes_for_table(db.db_id, pkq.table_oid)
        .unwrap()
        .into_iter()
        .map(|i| i.columns)
        .collect();
    assert_eq!(pkq_ix, [vec!["U", "a"], vec!["a", "U"]]);
    for (want, sql) in [
        ("23505", "INSERT INTO pkq VALUES (10, 1, 101)"),
        ("23505", "INSERT INTO pkq VALUES (20, 1, 100)"),
        ("23502", "INSERT INTO pkq VALUES (NULL, 1, 102)"),
    ] {
        assert_eq!(
            e.execute_statement(&s, sql, &[])
                .await
                .unwrap_err()
                .sqlstate(),
            want,
            "{sql}"
        );
    }

    // #3440: exact decimal Numeric rounding (ties away from zero), bounds, SQLSTATE, and direct to_i64.
    use RdbValue::{
        Float4 as F4, Float8 as F8, Int2 as I2, Int4 as I4, Int8 as I8, Null as Nu, Numeric as N,
    };
    for (expr, ty, want) in [
        ("'1.75'::numeric", "int", Ok(I4(2))),
        ("'1.0'::numeric", "int", Ok(I4(1))),
        ("'1.5'::numeric", "int", Ok(I4(2))),
        ("'-1.5'::numeric", "int", Ok(I4(-2))),
        ("'-0.00'::numeric", "int", Ok(I4(0))),
        ("'1e-999'::numeric", "int", Ok(I4(0))),
        ("'32767.49'::numeric", "int2", Ok(I2(i16::MAX))),
        ("'-32768.49'::numeric", "int2", Ok(I2(i16::MIN))),
        ("'32767.5'::numeric", "int2", Err("22003")),
        ("'-32768.5'::numeric", "int2", Err("22003")),
        ("'2147483647.49'::numeric", "int", Ok(I4(i32::MAX))),
        ("'-2147483648.49'::numeric", "int", Ok(I4(i32::MIN))),
        ("'2147483647.5'::numeric", "int", Err("22003")),
        ("'-2147483648.5'::numeric", "int", Err("22003")),
        (
            "'9223372036854775807.49'::numeric",
            "int8",
            Ok(I8(i64::MAX)),
        ),
        (
            "'-9223372036854775808.49'::numeric",
            "int8",
            Ok(I8(i64::MIN)),
        ),
        ("'9223372036854775807.5'::numeric", "int8", Err("22003")),
        ("'-9223372036854775808.5'::numeric", "int8", Err("22003")),
        ("'1e309'::numeric", "int8", Err("22003")),
        ("'2.5'::float8", "int", Ok(I4(2))),
        ("'NaN'::float8", "int8", Err("22003")),
        ("'1.0'::text", "int", Err("22P02")),
        ("'9223372036854775808'::text", "int8", Err("22003")),
        ("'NaN'::text", "numeric", Err("22P02")),
        ("'Infinity'::float8", "numeric", Err("22P02")),
        ("'1..2'::text", "numeric", Err("22P02")),
        ("NULL::numeric", "int", Ok(Nu)),
        ("'1e39'::float8", "real", Err("22003")),
        ("'-1e39'::float8", "real", Err("22003")),
        ("'1e-60'::float8", "real", Err("22003")),
        ("'-1e-60'::float8", "real", Err("22003")),
        ("'1e39'::text", "real", Err("22003")),
        ("'1e-60'::text", "real", Err("22003")),
        ("'1e309'::text", "float8", Err("22003")),
        ("'-1e309'::text", "float8", Err("22003")),
        ("'1e309'::numeric", "float8", Err("22003")),
        ("'1e-400'::text", "float8", Err("22003")),
        ("'1e-400'::numeric", "float8", Err("22003")),
        ("'1e-45'::float8", "real", Ok(F4(1e-45_f64 as f32))),
        ("'5e-324'::text", "float8", Ok(F8(5e-324))),
        ("'-0.0'::float8", "real", Ok(F4(-0.0))),
        ("'-0e999999'::text", "float8", Ok(F8(-0.0))),
        ("'Infinity'::float8", "real", Ok(F4(f32::INFINITY))),
        ("'-inf'::text", "float8", Ok(F8(f64::NEG_INFINITY))),
        ("'NaN'::text", "real", Ok(F4(f32::NAN))),
        ("'abc'::text", "float8", Err("22P02")),
        ("'abc'::text", "real", Err("22P02")),
        ("NULL::float8", "real", Ok(Nu)),
        ("1e400", "float8", Err("22003")),
        ("-1e400", "float8", Err("22003")),
        ("+1e400", "float8", Err("22003")),
        ("1e-400", "float8", Err("22003")),
        ("-1e-400", "float8", Err("22003")),
        ("5e-324", "float8", Ok(F8(5e-324))),
        ("0e400", "float8", Ok(F8(0.0))),
        ("-0.0", "float8", Ok(F8(-0.0))),
        ("1", "int8", Ok(I8(1))),
        ("1e", "float8", Err("42601")),
        ("1e+", "float8", Err("42601")),
        ("1e-", "float8", Err("42601")),
    ] {
        for q in [
            format!("SELECT CAST({expr} AS {ty})"),
            format!("SELECT ({expr})::{ty}"),
        ] {
            let got = e
                .execute_statement(&s, &q, &[])
                .await
                .map(|r| r.rows[0].values[0].clone())
                .map_err(|e| e.sqlstate());
            assert_eq!(got, want, "{q}");
        }
    }
    assert_eq!(
        rdb::expr::cast::to_i64(&N("NaN".into()))
            .unwrap_err()
            .sqlstate(),
        "22P02"
    );

    for sql in [
        "CREATE TABLE ov (id INT PRIMARY KEY, v BIGINT)",
        "INSERT INTO ov VALUES (1, 9223372036854775807), (2, 1), (3, -1)",
    ] {
        e.execute_statement(&s, sql, &[]).await.unwrap();
    }
    for (sql, want) in [
        ("SELECT 9223372036854775807 + 1", Err("22003")),
        ("SELECT SUM(v) FROM ov WHERE id <= 2", Err("22003")),
        ("SELECT SUM(v) FROM ov", Ok(I8(i64::MAX))),
        ("SELECT 9223372036854775806 + 1", Ok(I8(i64::MAX))),
        ("SELECT 1 / 0", Err("22012")),
        ("SELECT CAST('abc' AS int8)", Err("22P02")),
        (
            "SELECT SUM('1e308'::float8) FROM ov WHERE id <= 2",
            Err("22003"),
        ),
        (
            "SELECT AVG('1e308'::float8) FROM ov WHERE id <= 2",
            Err("22003"),
        ),
        (
            "SELECT SUM('-1e308'::float8) FROM ov WHERE id <= 2",
            Err("22003"),
        ),
        (
            "SELECT AVG('-1e308'::float8) FROM ov WHERE id <= 2",
            Err("22003"),
        ),
        (
            "SELECT SUM(CASE WHEN id = 1 THEN '1e308'::float8 ELSE '-1e308'::float8 END) FROM ov WHERE id <= 2",
            Ok(F8(0.0)),
        ),
        (
            "SELECT AVG(CASE WHEN id = 1 THEN '1e308'::float8 ELSE '-1e308'::float8 END) FROM ov WHERE id <= 2",
            Ok(F8(0.0)),
        ),
        (
            "SELECT SUM(CASE WHEN id = 1 THEN '1e308'::float8 WHEN id = 2 THEN '1e308'::float8 ELSE '-1e308'::float8 END) FROM ov",
            Err("22003"),
        ),
        (
            "SELECT SUM(CASE WHEN id = 1 THEN '1e308'::numeric ELSE '1e308'::float8 END) FROM ov WHERE id <= 2",
            Err("22003"),
        ),
        (
            "SELECT SUM(CASE WHEN id = 1 THEN '1e308'::float8 END) FROM ov WHERE id <= 2",
            Ok(F8(1e308)),
        ),
        ("SELECT SUM('1e308'::float8) FROM ov WHERE id = 0", Ok(Nu)),
        ("SELECT SUM(1.5::float8) FROM ov WHERE id <= 2", Ok(F8(3.0))),
        ("SELECT AVG(1.5::float8) FROM ov WHERE id <= 2", Ok(F8(1.5))),
        (
            "SELECT SUM(DISTINCT '1e308'::float8) FROM ov WHERE id <= 2",
            Ok(F8(1e308)),
        ),
        (
            "SELECT AVG(DISTINCT '1e308'::float8) FROM ov WHERE id <= 2",
            Ok(F8(1e308)),
        ),
        (
            "SELECT SUM('Infinity'::float8) FROM ov WHERE id <= 2",
            Ok(F8(f64::INFINITY)),
        ),
        (
            "SELECT AVG('-Infinity'::float8) FROM ov WHERE id <= 2",
            Ok(F8(f64::NEG_INFINITY)),
        ),
        (
            "SELECT SUM('NaN'::float8) FROM ov WHERE id <= 2",
            Ok(F8(f64::NAN)),
        ),
        (
            "SELECT AVG('NaN'::float8) FROM ov WHERE id <= 2",
            Ok(F8(f64::NAN)),
        ),
        (
            "SELECT SUM('1.50'::numeric) FROM ov WHERE id <= 2",
            Ok(N("3.00".into())),
        ),
        (
            "SELECT AVG('1.50'::numeric) FROM ov WHERE id <= 2",
            Ok(N("1.5000000000000000".into())),
        ),
    ] {
        let got = e
            .execute_statement(&s, sql, &[])
            .await
            .map(|r| r.rows[0].values[0].clone())
            .map_err(|e| e.sqlstate());
        assert_eq!(got, want, "{sql}");
    }
}

#[tokio::test]
async fn vector_topk_declines_compound_ordering_and_preserves_tied_pages() {
    let fix = FourShardFixture::new(RdbConfig::default(), 32 << 20);
    let s = sess();
    for sql in [
        "CREATE TABLE docs (id INT PRIMARY KEY, emb VECTOR(2) NOT NULL)",
        "INSERT INTO docs VALUES (1, '[1,0]'), (2, '[1,0]')",
        "CREATE INDEX docs_emb_idx ON docs USING hnsw (emb vector_l2_ops)",
    ] {
        fix.engine.execute_statement(&s, sql, &[]).await.unwrap();
    }

    let query_ids = async |sql: &str| {
        fix.engine
            .execute_statement(&s, sql, &[])
            .await
            .unwrap()
            .rows
            .into_iter()
            .map(|row| int8(&row.values[0]))
            .collect::<Vec<_>>()
    };
    let explain = async |sql: &str| {
        let res = fix
            .engine
            .execute_statement(&s, &format!("EXPLAIN {sql}"), &[])
            .await
            .unwrap();
        match &res.rows[0].values[0] {
            RdbValue::Text(t) => t.clone(),
            other => panic!("expected EXPLAIN text, got {other:?}"),
        }
    };

    // Valid single-key distance ordering still accelerates with VectorTopK.
    let single_sql = "SELECT id FROM docs ORDER BY emb <-> '[1,0]' LIMIT 1";
    let single_plan = explain(single_sql).await;
    assert!(
        single_plan.contains("VectorTopK"),
        "expected VectorTopK for single-key query, got: {single_plan}"
    );
    assert!(
        single_plan.contains("top_k=1"),
        "expected top_k=1 for single-key query, got: {single_plan}"
    );

    // Tied distances with opposing secondary tie-breaks must decline VectorTopK
    // and match their WHERE true forced-scan controls.
    let asc_sql = "SELECT id FROM docs ORDER BY emb <-> '[1,0]', id ASC LIMIT 1";
    let asc_ctrl = "SELECT id FROM docs WHERE true ORDER BY emb <-> '[1,0]', id ASC LIMIT 1";
    let desc_sql = "SELECT id FROM docs ORDER BY emb <-> '[1,0]', id DESC LIMIT 1";
    let desc_ctrl = "SELECT id FROM docs WHERE true ORDER BY emb <-> '[1,0]', id DESC LIMIT 1";
    let asc_rows = query_ids(asc_sql).await;
    let desc_rows = query_ids(desc_sql).await;
    assert_eq!(
        asc_rows,
        query_ids(asc_ctrl).await,
        "ASC tie-break mismatch vs forced-scan control (DESC returned {desc_rows:?})"
    );
    assert_eq!(
        desc_rows,
        query_ids(desc_ctrl).await,
        "DESC tie-break mismatch vs forced-scan control (ASC returned {asc_rows:?})"
    );
    assert_eq!(asc_rows, vec![1]);
    assert_eq!(desc_rows, vec![2]);
    assert_ne!(asc_rows, desc_rows);
    for sql in [asc_sql, asc_ctrl, desc_sql, desc_ctrl] {
        let plan = explain(sql).await;
        assert!(
            plan.contains("StreamingSeqScan") && !plan.contains("VectorTopK"),
            "expected StreamingSeqScan without VectorTopK for `{sql}`, got: {plan}"
        );
    }

    // Equal-distance group spanning an OFFSET boundary yields disjoint ordered pages.
    fix.engine
        .execute_statement(
            &s,
            "INSERT INTO docs VALUES (3, '[1,0]'), (4, '[0,0]')",
            &[],
        )
        .await
        .unwrap();
    for (p1_sql, p1_ctrl, p2_sql, p2_ctrl, want_p1, want_p2) in [
        (
            "SELECT id FROM docs ORDER BY emb <-> '[1,0]', id ASC LIMIT 2 OFFSET 0",
            "SELECT id FROM docs WHERE true ORDER BY emb <-> '[1,0]', id ASC LIMIT 2 OFFSET 0",
            "SELECT id FROM docs ORDER BY emb <-> '[1,0]', id ASC LIMIT 2 OFFSET 2",
            "SELECT id FROM docs WHERE true ORDER BY emb <-> '[1,0]', id ASC LIMIT 2 OFFSET 2",
            vec![1, 2],
            vec![3, 4],
        ),
        (
            "SELECT id FROM docs ORDER BY emb <-> '[1,0]', id DESC LIMIT 2 OFFSET 0",
            "SELECT id FROM docs WHERE true ORDER BY emb <-> '[1,0]', id DESC LIMIT 2 OFFSET 0",
            "SELECT id FROM docs ORDER BY emb <-> '[1,0]', id DESC LIMIT 2 OFFSET 2",
            "SELECT id FROM docs WHERE true ORDER BY emb <-> '[1,0]', id DESC LIMIT 2 OFFSET 2",
            vec![3, 2],
            vec![1, 4],
        ),
    ] {
        for sql in [p1_sql, p1_ctrl, p2_sql, p2_ctrl] {
            let plan = explain(sql).await;
            assert!(
                plan.contains("StreamingSeqScan") && !plan.contains("VectorTopK"),
                "expected StreamingSeqScan without VectorTopK for `{sql}`, got: {plan}"
            );
        }
        let p1 = query_ids(p1_sql).await;
        let p2 = query_ids(p2_sql).await;
        assert_eq!(p1, query_ids(p1_ctrl).await);
        assert_eq!(p2, query_ids(p2_ctrl).await);
        assert_eq!(p1, want_p1);
        assert_eq!(p2, want_p2);
        assert!(p1.iter().all(|id| !p2.contains(id)));
    }

    // Incompatible L2 index must decline cosine/inner-product probes and match unindexed parity.
    for sql in [
        "INSERT INTO docs VALUES (5, '[0,0.2]'), (6, '[0.1,1.0]'), (7, '[1.0,2.0]')",
        "CREATE TABLE docs_ref (id INT PRIMARY KEY, emb VECTOR(2) NOT NULL)",
        "INSERT INTO docs_ref VALUES (1, '[1,0]'), (2, '[1,0]'), (3, '[1,0]'), (4, '[0,0]'), (5, '[0,0.2]'), (6, '[0.1,1.0]'), (7, '[1.0,2.0]')",
    ] {
        fix.engine.execute_statement(&s, sql, &[]).await.unwrap();
    }
    let issue_plan = explain("SELECT id FROM docs ORDER BY emb <=> '[1,0]' LIMIT 1").await;
    assert!(
        issue_plan.contains("StreamingSeqScan") && !issue_plan.contains("VectorTopK"),
        "expected StreamingSeqScan for cosine on L2 index, got: {issue_plan}"
    );
    let [l2_sql, cos_sql, ip_sql] = [
        "SELECT id FROM docs ORDER BY emb <-> '[0,1]' LIMIT 1",
        "SELECT id FROM docs ORDER BY emb <=> '[0,1]' LIMIT 1",
        "SELECT id FROM docs ORDER BY emb <#> '[0,1]' LIMIT 1",
    ];
    let l2_plan = explain(l2_sql).await;
    assert!(l2_plan.contains("VectorTopK"), "got: {l2_plan}");
    for (sql, op, want) in [(l2_sql, "<->", 6), (cos_sql, "<=>", 5), (ip_sql, "<#>", 7)] {
        let ref_sql = format!("SELECT id FROM docs_ref ORDER BY emb {op} '[0,1]' LIMIT 1");
        let got = query_ids(sql).await;
        assert_eq!(
            got,
            query_ids(&ref_sql).await,
            "parity mismatch for `{sql}`"
        );
        assert_eq!(got, vec![want], "unexpected winner for `{sql}`");
    }
    for sql in [cos_sql, ip_sql] {
        let plan = explain(sql).await;
        assert!(
            plan.contains("StreamingSeqScan") && !plan.contains("VectorTopK"),
            "expected StreamingSeqScan for `{sql}`, got: {plan}"
        );
    }
    // Matching SPFresh cosine index accelerates even when L2 HNSW appears first.
    let cos_ddl = "CREATE INDEX docs_emb_cos_idx ON docs USING spfresh (emb vector_cosine_ops)";
    fix.engine
        .execute_statement(&s, cos_ddl, &[])
        .await
        .unwrap();
    let cos_plan = explain(cos_sql).await;
    assert!(
        cos_plan.contains("VectorTopK") && cos_plan != l2_plan,
        "got: {cos_plan}"
    );
    assert_eq!(query_ids(cos_sql).await, vec![5]);
    let ip_plan = explain(ip_sql).await;
    assert!(
        ip_plan.contains("StreamingSeqScan") && !ip_plan.contains("VectorTopK"),
        "expected StreamingSeqScan for `{ip_sql}`, got: {ip_plan}"
    );
    assert_eq!(query_ids(ip_sql).await, vec![7]);
    assert_eq!(explain(l2_sql).await, l2_plan);
    assert_eq!(query_ids(l2_sql).await, vec![6]);
}
