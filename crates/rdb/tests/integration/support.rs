#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use contracts::{
    rdb::{
        RdbColumnType, RdbError, RdbErrorCode, RdbIsolationLevel, RdbPort, RdbQueryResult,
        RdbSessionContext, RdbTxId, RdbValue,
    },
    slab::SlabPort,
    sqs::SqsPort,
    table::{
        AttributeValue, PlatformTableClient, PlatformTableEnsurePort, PutItemReq, ReturnValues,
        TablePort, platform_specs::rdb_platform_table_specs,
    },
};
use contracts_test_support::{MemSlab, RecordingSqs};
use model::Result;
use rdb::{
    RdbConfig, RdbEngine, RdbStoreRouter, SingleStoreRouter,
    catalog::{
        TableMeta,
        codec::{CatalogRecord, encode_catalog_record},
    },
    storage::{
        branch_io::scan_prefix_all,
        keys::{encode_order_key, table_row_key, table_row_prefix},
    },
};
use std::{collections::BTreeMap, path::Path, sync::Arc};
use table::engine::TableEngine;
use volume::{Limits, Store, device::Group};

pub fn t(s: &str) -> RdbValue {
    RdbValue::Text(s.into())
}

pub fn col_names(r: &RdbQueryResult) -> Vec<&str> {
    r.columns.iter().map(|c| c.name.as_str()).collect()
}

pub fn row_values(r: RdbQueryResult) -> Vec<Vec<RdbValue>> {
    r.rows.into_iter().map(|row| row.values).collect()
}

pub fn open_store(path: &Path, size_bytes: u64, create: bool) -> Arc<Store> {
    let group = if create {
        Group::create_image(path, size_bytes).expect("create image")
    } else {
        Group::open(std::slice::from_ref(&path.to_path_buf())).expect("reopen image")
    };
    Arc::new(Store::new(group, Limits::default()).expect("store"))
}

pub fn new_platform_client(store: &Arc<Store>, slab: &Arc<MemSlab>) -> PlatformTableClient {
    let tbl = Arc::new(TableEngine::new(
        Arc::clone(store),
        Arc::clone(slab) as Arc<dyn SlabPort>,
    ));
    let ensure: Arc<dyn PlatformTableEnsurePort> = tbl.clone();
    PlatformTableClient::new(tbl as Arc<dyn TablePort>, ensure)
}

pub struct FourShardRouter {
    pub stores: Vec<Arc<Store>>,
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

pub struct RdbHarness {
    pub _dir: tempfile::TempDir,
    pub store: Arc<Store>,
    pub slab: Arc<MemSlab>,
    pub sqs: Arc<RecordingSqs>,
    pub engine: Arc<RdbEngine>,
}

impl RdbHarness {
    pub fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = open_store(&dir.path().join("rdb-test.img"), 32 << 20, true);
        let slab = Arc::new(MemSlab::default());
        let platform = new_platform_client(&store, &slab);
        let sqs = Arc::new(RecordingSqs::with_lookup(
            "https://sqs.us-east-1.gamja.local",
        ));
        let router = Arc::new(SingleStoreRouter::new(Arc::clone(&store)));
        let engine = RdbEngine::open(
            router,
            Arc::clone(&slab) as Arc<dyn SlabPort>,
            platform,
            Some(Arc::clone(&sqs) as Arc<dyn SqsPort>),
            RdbConfig::default(),
        )
        .unwrap();
        Self {
            _dir: dir,
            store,
            slab,
            sqs,
            engine,
        }
    }

    pub fn reopen(self) -> Self {
        let Self {
            _dir,
            store,
            slab,
            sqs,
            engine,
        } = self;
        drop(engine);
        drop(store);
        let store = open_store(&_dir.path().join("rdb-test.img"), 32 << 20, false);
        let platform = new_platform_client(&store, &slab);
        let router = Arc::new(SingleStoreRouter::new(Arc::clone(&store)));
        let engine = RdbEngine::open(
            router,
            Arc::clone(&slab) as Arc<dyn SlabPort>,
            platform,
            Some(Arc::clone(&sqs) as Arc<dyn SqsPort>),
            RdbConfig::default(),
        )
        .unwrap();
        Self {
            _dir,
            store,
            slab,
            sqs,
            engine,
        }
    }

    pub async fn exec(&self, s: &RdbSessionContext, sql: &str) -> RdbQueryResult {
        self.engine.execute_statement(s, sql, &[]).await.expect(sql)
    }

    pub async fn exec_p(&self, s: &RdbSessionContext, sql: &str, p: &[RdbValue]) -> RdbQueryResult {
        self.engine.execute_statement(s, sql, p).await.expect(sql)
    }

    pub async fn err(&self, s: &RdbSessionContext, sql: &str) -> RdbError {
        self.engine
            .execute_statement(s, sql, &[])
            .await
            .expect_err(sql)
    }

    pub async fn err_p(&self, s: &RdbSessionContext, sql: &str, p: &[RdbValue]) -> RdbError {
        self.engine
            .execute_statement(s, sql, p)
            .await
            .expect_err(sql)
    }

    pub async fn begin(
        &self,
        s: &RdbSessionContext,
        iso: RdbIsolationLevel,
    ) -> (RdbSessionContext, RdbTxId) {
        let tx = self.engine.begin_tx(s, iso, false).await.unwrap();
        let mut ts = s.clone();
        ts.tx_id = Some(tx.tx_id);
        ts.isolation = iso;
        (ts, tx.tx_id)
    }

    pub async fn exec_all(&self, s: &RdbSessionContext, stmts: &[&str]) {
        for sql in stmts {
            self.exec(s, sql).await;
        }
    }

    pub async fn rows(&self, s: &RdbSessionContext, sql: &str) -> Vec<Vec<RdbValue>> {
        row_values(self.exec(s, sql).await)
    }

    pub async fn assert_cols_rows(
        &self,
        s: &RdbSessionContext,
        sql: &str,
        expected_cols: &[&str],
        expected_rows: Vec<Vec<RdbValue>>,
    ) {
        let res = self.exec(s, sql).await;
        assert_eq!(col_names(&res), expected_cols, "cols: {sql}");
        assert_eq!(row_values(res), expected_rows, "rows: {sql}");
    }

    pub async fn assert_err_code(
        &self,
        s: &RdbSessionContext,
        sql: &str,
        code: RdbErrorCode,
    ) -> RdbError {
        let e = self.err(s, sql).await;
        assert_eq!(e.code, code, "{sql}: {e:?}");
        e
    }

    pub async fn assert_err_state(
        &self,
        s: &RdbSessionContext,
        sql: &str,
        code: RdbErrorCode,
        state: &str,
    ) -> RdbError {
        let e = self.err(s, sql).await;
        assert_eq!((e.code, e.sqlstate()), (code, state), "{sql}: {e:?}");
        e
    }

    pub async fn explain(&self, s: &RdbSessionContext, sql: &str) -> String {
        self.explain_p(s, sql, &[]).await
    }

    pub async fn explain_p(&self, s: &RdbSessionContext, sql: &str, p: &[RdbValue]) -> String {
        let res = self.exec_p(s, &format!("EXPLAIN {sql}"), p).await;
        match &res.rows[0].values[0] {
            RdbValue::Text(plan) => plan.clone(),
            other => panic!("unexpected EXPLAIN value for {sql}: {other:?}"),
        }
    }

    pub fn db_id(&self, s: &RdbSessionContext) -> u32 {
        self.engine
            .catalog()
            .require_database(&s.cluster, &s.database)
            .unwrap()
            .db_id
    }

    pub fn table(&self, db_id: u32, schema: &str, name: &str) -> TableMeta {
        self.engine
            .catalog()
            .get_table(db_id, schema, name)
            .unwrap()
            .unwrap()
    }

    pub fn raw_rows(&self, db_id: u32, table_oid: u32) -> Vec<(Vec<u8>, Vec<u8>)> {
        let snap = self.store.snapshot().unwrap();
        scan_prefix_all(&snap, None, None, &table_row_prefix(db_id, table_oid)).unwrap()
    }

    pub fn pk_key(db_id: u32, table_oid: u32, pk: &[RdbValue]) -> Vec<u8> {
        table_row_key(db_id, table_oid, &encode_order_key(pk))
    }

    pub fn put_catalog_item(
        &self,
        table_idx: usize,
        db_id: u32,
        key_col: &str,
        key_val: &str,
        record: &CatalogRecord,
    ) {
        let platform = new_platform_client(&self.store, &self.slab);
        let tid = platform.ensure_tables(&rdb_platform_table_specs()).unwrap()[table_idx];
        let payload = encode_catalog_record(record).unwrap();
        let item = BTreeMap::from([
            ("db_id".into(), AttributeValue::S(db_id.to_string())),
            (key_col.into(), AttributeValue::S(key_val.into())),
            ("payload".into(), AttributeValue::B(payload)),
        ]);
        platform
            .tables()
            .put_item(&PutItemReq {
                table_id: tid,
                item,
                condition: None,
                return_values: ReturnValues::None,
            })
            .unwrap();
    }

    pub fn bump_table_version_raw(&self, db_id: u32, schema: &str, name: &str, delta: u64) -> u64 {
        let mut meta = self.table(db_id, schema, name);
        meta.schema_version = meta.schema_version.saturating_add(delta);
        let ver = meta.schema_version;
        self.put_catalog_item(
            3,
            db_id,
            "table_key",
            &format!("{schema}.{name}"),
            &CatalogRecord::Table(meta),
        );
        ver
    }

    pub fn bump_index_ts_raw(
        &self,
        db_id: u32,
        schema: &str,
        name: &str,
        delta: u64,
        table_name: Option<&str>,
    ) -> u64 {
        let mut ix = self
            .engine
            .catalog()
            .list_indexes(db_id)
            .unwrap()
            .into_iter()
            .find(|i| i.schema_name == schema && i.name == name)
            .unwrap();
        if let Some(tbl) = table_name {
            ix.table_name = tbl.into();
        }
        ix.created_at_ms = ix.created_at_ms.saturating_add(delta);
        let ts = ix.created_at_ms;
        self.put_catalog_item(
            4,
            db_id,
            "index_key",
            &format!("{schema}.{name}"),
            &CatalogRecord::Index(ix),
        );
        ts
    }

    pub async fn assert_stale_stage_rejected(
        &self,
        tx_s: &RdbSessionContext,
        tx_id: RdbTxId,
        key: Vec<u8>,
        ver: u64,
        types: &[RdbColumnType],
        vals: &[RdbValue],
    ) {
        self.engine
            .tx_manager()
            .stage_row(tx_id, key, None, ver, types, vals)
            .unwrap();
        let err = self.engine.commit_tx(tx_s, tx_id).await.unwrap_err();
        assert_eq!(
            (err.code, err.sqlstate()),
            (RdbErrorCode::SerializationFailure, "40001")
        );
    }
}

pub async fn exec(e: &RdbEngine, s: &RdbSessionContext, sql: &str) -> RdbQueryResult {
    e.execute_statement(s, sql, &[]).await.expect(sql)
}

pub async fn exec_p(
    e: &RdbEngine,
    s: &RdbSessionContext,
    sql: &str,
    p: &[RdbValue],
) -> RdbQueryResult {
    e.execute_statement(s, sql, p).await.expect(sql)
}

pub async fn err(e: &RdbEngine, s: &RdbSessionContext, sql: &str) -> RdbError {
    e.execute_statement(s, sql, &[]).await.expect_err(sql)
}
