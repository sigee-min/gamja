#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use contracts::{
    rdb::{
        RdbError, RdbIsolationLevel, RdbPort, RdbQueryResult, RdbSessionContext, RdbTxId, RdbValue,
    },
    slab::SlabPort,
    sqs::SqsPort,
    table::{PlatformTableClient, PlatformTableEnsurePort, TablePort},
};
use contracts_test_support::{MemSlab, RecordingSqs};
use model::Result;
use rdb::{RdbConfig, RdbEngine, RdbStoreRouter, SingleStoreRouter};
use std::{path::Path, sync::Arc};
use table::engine::TableEngine;
use volume::{Limits, Store, device::Group};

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
        );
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
        );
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
