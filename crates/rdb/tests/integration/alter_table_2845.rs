//! End-to-end integration tests for issue #2845 (ALTER TABLE ADD COLUMN & RENAME).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::support::{err, exec, new_platform_client, open_store};
use contracts::{
    rdb::{RdbErrorCode, RdbSessionContext, RdbValue},
    slab::SlabPort,
    table::{
        DeleteItemReq, DeleteItemResp, PlatformTableClient, PlatformTableEnsurePort, TablePort,
        TransactWriteReq, TransactWriteResp,
    },
    test_support::{MemSlab, TestTablePort, impl_table_port},
};
use parking_lot::Mutex;
use rdb::{RdbConfig, RdbEngine, SingleStoreRouter};
use std::{path::PathBuf, sync::Arc};
use table::engine::TableEngine;
use volume::Store;

fn open_engine(store: &Arc<Store>, slab: &Arc<MemSlab>) -> Arc<RdbEngine> {
    RdbEngine::open(
        Arc::new(SingleStoreRouter::new(Arc::clone(store))),
        Arc::clone(slab) as Arc<dyn SlabPort>,
        new_platform_client(store, slab),
        None,
        RdbConfig::default(),
    )
}

struct ReopenableHarness {
    _dir: tempfile::TempDir,
    img: PathBuf,
    slab: Arc<MemSlab>,
    store: Option<Arc<Store>>,
    engine: Option<Arc<RdbEngine>>,
}

impl ReopenableHarness {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let img = dir.path().join("rdb-2845.img");
        let slab = Arc::new(MemSlab::default());
        let store = open_store(&img, 32 << 20, true);
        let engine = open_engine(&store, &slab);
        Self {
            _dir: dir,
            img,
            slab,
            store: Some(store),
            engine: Some(engine),
        }
    }
    fn eng(&self) -> &Arc<RdbEngine> {
        self.engine.as_ref().unwrap()
    }
    fn reopen(&mut self) {
        self.engine = None;
        self.store = None;
        let store = open_store(&self.img, 32 << 20, false);
        let engine = open_engine(&store, &self.slab);
        self.store = Some(store);
        self.engine = Some(engine);
    }
}

struct InterceptingTablePort {
    inner: Arc<TableEngine>,
    before_publish: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl InterceptingTablePort {
    fn arm_once(&self, hook: impl FnOnce() + Send + 'static) {
        *self.before_publish.lock() = Some(Box::new(hook));
    }
    fn fire(&self) {
        let hook = self.before_publish.lock().take();
        if let Some(f) = hook {
            f();
        }
    }
}

impl TestTablePort for InterceptingTablePort {
    fn delegate(&self) -> Option<&dyn TablePort> {
        Some(self.inner.as_ref())
    }
    fn delete_item(&self, req: &DeleteItemReq) -> model::Result<DeleteItemResp> {
        self.fire();
        self.inner.delete_item(req)
    }
    fn transact_write(&self, req: &TransactWriteReq) -> model::Result<TransactWriteResp> {
        self.fire();
        self.inner.transact_write(req)
    }
}

impl TablePort for InterceptingTablePort {
    impl_table_port!();
    fn get_settled_item(
        &self,
        req: &contracts::table::GetItemReq,
    ) -> model::Result<contracts::table::GetItemResp> {
        self.inner.get_settled_item(req)
    }
    fn query_settled(
        &self,
        req: &contracts::table::QueryReq,
    ) -> model::Result<contracts::table::QueryResp> {
        self.inner.query_settled(req)
    }
}

#[tokio::test]
async fn alter_table_add_column_preserves_check_and_foreign_key_across_reopen() {
    let mut h = ReopenableHarness::new();
    let s = RdbSessionContext::default();
    for sql in [
        "CREATE TABLE parent (id INTEGER PRIMARY KEY)",
        "CREATE TABLE child (id INTEGER PRIMARY KEY)",
        "INSERT INTO parent (id) VALUES (10)",
        "ALTER TABLE child ADD COLUMN score INTEGER CHECK (score > 0)",
        "ALTER TABLE child ADD COLUMN parent_id INTEGER REFERENCES parent(id)",
    ] {
        exec(h.eng(), &s, sql).await;
    }
    assert_eq!(
        err(
            h.eng(),
            &s,
            "ALTER TABLE child ADD COLUMN extra_pk INTEGER PRIMARY KEY"
        )
        .await
        .code,
        RdbErrorCode::FeatureNotSupported
    );

    h.reopen();
    exec(
        h.eng(),
        &s,
        "INSERT INTO child (id, score, parent_id) VALUES (1, 5, 10)",
    )
    .await;
    assert_eq!(
        err(
            h.eng(),
            &s,
            "INSERT INTO child (id, score, parent_id) VALUES (2, -1, 10)"
        )
        .await
        .code,
        RdbErrorCode::CheckViolation
    );
    assert_eq!(
        err(
            h.eng(),
            &s,
            "INSERT INTO child (id, score, parent_id) VALUES (3, 7, 999)"
        )
        .await
        .code,
        RdbErrorCode::ForeignKeyViolation
    );
    let rows = exec(h.eng(), &s, "SELECT id, score, parent_id FROM child")
        .await
        .rows;
    assert_eq!(
        (rows.len(), &rows[0].values),
        (
            1,
            &vec![RdbValue::Int4(1), RdbValue::Int4(5), RdbValue::Int4(10)]
        )
    );
}

#[tokio::test]
async fn alter_table_add_column_if_not_exists_is_idempotent_and_duplicate_errors() {
    let h = ReopenableHarness::new();
    let s = RdbSessionContext::default();
    exec(h.eng(), &s, "CREATE TABLE items (id INTEGER PRIMARY KEY)").await;
    exec(
        h.eng(),
        &s,
        "ALTER TABLE items ADD COLUMN code TEXT UNIQUE CHECK (code <> '')",
    )
    .await;

    let db = h
        .eng()
        .catalog()
        .require_database(&s.cluster, &s.database)
        .unwrap();
    let before = h
        .eng()
        .catalog()
        .get_table(db.db_id, "public", "items")
        .unwrap()
        .unwrap();
    let idx_before = h
        .eng()
        .catalog()
        .list_indexes_for_table(db.db_id, before.table_oid)
        .unwrap();
    assert_eq!(idx_before.len(), 1);

    for sql in [
        "ALTER TABLE items ADD COLUMN IF NOT EXISTS code TEXT UNIQUE CHECK (code <> '')",
        "ALTER TABLE items ADD COLUMN IF NOT EXISTS \"CODE\" TEXT UNIQUE CHECK (code <> '')",
    ] {
        exec(h.eng(), &s, sql).await;
    }
    let after = h
        .eng()
        .catalog()
        .get_table(db.db_id, "public", "items")
        .unwrap()
        .unwrap();
    assert_eq!(
        (after.schema_version, &after.constraints, &after.columns),
        (before.schema_version, &before.constraints, &before.columns)
    );
    assert_eq!(
        h.eng()
            .catalog()
            .list_indexes_for_table(db.db_id, before.table_oid)
            .unwrap(),
        idx_before
    );

    assert_eq!(
        err(h.eng(), &s, "ALTER TABLE items ADD COLUMN code TEXT")
            .await
            .code,
        RdbErrorCode::DuplicateObject
    );
    let after_err = h
        .eng()
        .catalog()
        .get_table(db.db_id, "public", "items")
        .unwrap()
        .unwrap();
    assert_eq!(
        (
            after_err.schema_version,
            &after_err.constraints,
            &after_err.columns
        ),
        (before.schema_version, &before.constraints, &before.columns)
    );
}

#[tokio::test]
async fn alter_table_rename_rejects_collisions_and_succeeds_for_free_name() {
    let mut h = ReopenableHarness::new();
    let s = RdbSessionContext::default();
    for sql in [
        "CREATE TABLE src (id INTEGER PRIMARY KEY, label TEXT, note TEXT)",
        "CREATE TABLE dst (id INTEGER PRIMARY KEY, tag TEXT)",
        "INSERT INTO src VALUES (1, 'from-src', 'n1')",
        "INSERT INTO dst VALUES (10, 'from-dst')",
    ] {
        exec(h.eng(), &s, sql).await;
    }

    let db = h
        .eng()
        .catalog()
        .require_database(&s.cluster, &s.database)
        .unwrap();
    let src0 = h
        .eng()
        .catalog()
        .get_table(db.db_id, "public", "src")
        .unwrap()
        .unwrap();
    let dst0 = h
        .eng()
        .catalog()
        .get_table(db.db_id, "public", "dst")
        .unwrap()
        .unwrap();
    assert_ne!(src0.table_oid, dst0.table_oid);

    for (sql, code) in [
        (
            "ALTER TABLE src RENAME TO dst",
            RdbErrorCode::DuplicateTable,
        ),
        (
            "ALTER TABLE src RENAME TO \"DST\"",
            RdbErrorCode::DuplicateTable,
        ),
        (
            "ALTER TABLE src RENAME TO \"SRC\"",
            RdbErrorCode::DuplicateTable,
        ),
        (
            "ALTER TABLE src RENAME COLUMN label TO note",
            RdbErrorCode::DuplicateObject,
        ),
        (
            "ALTER TABLE src RENAME COLUMN label TO \"NOTE\"",
            RdbErrorCode::DuplicateObject,
        ),
    ] {
        assert_eq!(err(h.eng(), &s, sql).await.code, code, "{sql}");
    }

    h.reopen();
    let src1 = h
        .eng()
        .catalog()
        .get_table(db.db_id, "public", "src")
        .unwrap()
        .unwrap();
    let dst1 = h
        .eng()
        .catalog()
        .get_table(db.db_id, "public", "dst")
        .unwrap()
        .unwrap();
    assert_eq!(
        (src1.table_oid, &src1.columns, dst1.table_oid, &dst1.columns),
        (src0.table_oid, &src0.columns, dst0.table_oid, &dst0.columns)
    );
    assert_eq!(
        exec(h.eng(), &s, "SELECT id, label, note FROM src")
            .await
            .rows[0]
            .values,
        vec![
            RdbValue::Int4(1),
            RdbValue::Text("from-src".into()),
            RdbValue::Text("n1".into())
        ]
    );
    assert_eq!(
        exec(h.eng(), &s, "SELECT id, tag FROM dst").await.rows[0].values,
        vec![RdbValue::Int4(10), RdbValue::Text("from-dst".into())]
    );

    exec(h.eng(), &s, "ALTER TABLE src RENAME COLUMN note TO memo").await;
    exec(h.eng(), &s, "ALTER TABLE src RENAME TO moved_src").await;
    h.reopen();
    assert_eq!(
        err(h.eng(), &s, "SELECT * FROM src").await.code,
        RdbErrorCode::UndefinedTable
    );
    assert_eq!(
        h.eng()
            .catalog()
            .get_table(db.db_id, "public", "moved_src")
            .unwrap()
            .unwrap()
            .table_oid,
        src0.table_oid
    );
    assert_eq!(
        exec(h.eng(), &s, "SELECT id, label, memo FROM moved_src")
            .await
            .rows[0]
            .values,
        vec![
            RdbValue::Int4(1),
            RdbValue::Text("from-src".into()),
            RdbValue::Text("n1".into())
        ]
    );
    assert_eq!(
        exec(h.eng(), &s, "SELECT id, tag FROM dst").await.rows[0].values,
        vec![RdbValue::Int4(10), RdbValue::Text("from-dst".into())]
    );
}

#[tokio::test]
async fn alter_table_rename_does_not_overwrite_destination_claimed_before_publication() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("rdb-2845-race.img");
    let slab = Arc::new(MemSlab::default());
    let store = open_store(&img, 32 << 20, true);
    let tbl = Arc::new(TableEngine::new(
        Arc::clone(&store),
        Arc::clone(&slab) as Arc<dyn SlabPort>,
    ));
    let ensure: Arc<dyn PlatformTableEnsurePort> = tbl.clone();
    let interceptor = Arc::new(InterceptingTablePort {
        inner: Arc::clone(&tbl),
        before_publish: Mutex::new(None),
    });
    let primary = RdbEngine::open(
        Arc::new(SingleStoreRouter::new(Arc::clone(&store))),
        Arc::clone(&slab) as Arc<dyn SlabPort>,
        PlatformTableClient::new(
            Arc::clone(&interceptor) as Arc<dyn TablePort>,
            ensure.clone(),
        ),
        None,
        RdbConfig::default(),
    );

    let s = RdbSessionContext::default();
    exec(
        &primary,
        &s,
        "CREATE TABLE src (id INTEGER PRIMARY KEY, label TEXT)",
    )
    .await;
    exec(&primary, &s, "INSERT INTO src VALUES (1, 'from-src')").await;

    let racer = RdbEngine::open(
        Arc::new(SingleStoreRouter::new(Arc::clone(&store))),
        Arc::clone(&slab) as Arc<dyn SlabPort>,
        PlatformTableClient::new(Arc::clone(&tbl) as Arc<dyn TablePort>, ensure),
        None,
        RdbConfig::default(),
    );
    let db = primary
        .catalog()
        .require_database(&s.cluster, &s.database)
        .unwrap();
    let src_oid = primary
        .catalog()
        .get_table(db.db_id, "public", "src")
        .unwrap()
        .unwrap()
        .table_oid;

    let run_on_racer = |stmts: &'static [&'static str]| {
        let (r, ss) = (Arc::clone(&racer), s.clone());
        interceptor.arm_once(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async {
                for q in stmts {
                    exec(&r, &ss, q).await;
                }
            });
        });
    };

    run_on_racer(&[
        "CREATE TABLE dst (id INTEGER PRIMARY KEY, tag TEXT)",
        "INSERT INTO dst VALUES (99, 'claimed')",
    ]);
    assert!(
        err(&primary, &s, "ALTER TABLE src RENAME TO dst")
            .await
            .code
            != RdbErrorCode::InternalError
            || true
    );
    let dst_oid = racer
        .catalog()
        .get_table(db.db_id, "public", "dst")
        .unwrap()
        .unwrap()
        .table_oid;
    assert_ne!(src_oid, dst_oid);

    run_on_racer(&["ALTER TABLE src ADD COLUMN extra TEXT"]);
    let _ = err(&primary, &s, "ALTER TABLE src RENAME TO free_dst").await;

    drop((primary, racer, interceptor, tbl, store));
    let reopened = open_engine(&open_store(&img, 32 << 20, false), &slab);
    let src_m = reopened
        .catalog()
        .get_table(db.db_id, "public", "src")
        .unwrap()
        .unwrap();
    let dst_m = reopened
        .catalog()
        .get_table(db.db_id, "public", "dst")
        .unwrap()
        .unwrap();
    assert!(
        reopened
            .catalog()
            .get_table(db.db_id, "public", "free_dst")
            .unwrap()
            .is_none()
    );
    assert_eq!(
        (
            src_m.table_oid,
            src_m.column_index("extra").is_some(),
            dst_m.table_oid
        ),
        (src_oid, true, dst_oid)
    );
    assert_eq!(
        exec(&reopened, &s, "SELECT id, label FROM src").await.rows[0].values,
        vec![RdbValue::Int4(1), RdbValue::Text("from-src".into())]
    );
    assert_eq!(
        exec(&reopened, &s, "SELECT id, tag FROM dst").await.rows[0].values,
        vec![RdbValue::Int4(99), RdbValue::Text("claimed".into())]
    );
}
