//! End-to-end integration tests for issue #2845:
//! - ALTER TABLE ADD COLUMN preserves inline CHECK and REFERENCES constraints across reopen
//! - ALTER TABLE ADD COLUMN IF NOT EXISTS is idempotent while unguarded duplicates error
//! - ALTER TABLE RENAME TABLE / RENAME COLUMN reject collisions (including normalized names)
//!   and protect source identity & destination availability at publication.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use contracts::{
    rdb::{RdbErrorCode, RdbPort, RdbSessionContext, RdbValue},
    slab::SlabPort,
    table::{
        AbortTransactReq, BatchGetReq, BatchGetResp, BatchWriteReq, BatchWriteResp,
        CommitTransactReq, DeleteItemReq, DeleteItemResp, GetItemReq, GetItemResp,
        PlatformTableClient, PlatformTableEnsurePort, PrepareTransactReq, PrepareTransactResp,
        PutItemReq, PutItemResp, QueryReq, QueryResp, TableId, TableMetricsSnapshot, TablePort,
        TransactWriteReq, TransactWriteResp, UpdateItemReq, UpdateItemResp,
    },
    test_support::MemSlab,
};
use parking_lot::Mutex;
use rdb::{RdbConfig, RdbEngine, SingleStoreRouter};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};
use table::engine::TableEngine;
use volume::{Limits, Store, device::Group};

fn open_store(path: &Path, create: bool) -> Arc<Store> {
    let group = if create {
        Group::create_image(path, 32 << 20).expect("create image")
    } else {
        Group::open(std::slice::from_ref(&path.to_path_buf())).expect("reopen image")
    };
    Arc::new(Store::new(group, Limits::default()).expect("store"))
}

fn open_engine_on_store(store: &Arc<Store>, slab: &Arc<MemSlab>) -> Arc<RdbEngine> {
    let tbl_engine = Arc::new(TableEngine::new(
        Arc::clone(store),
        Arc::clone(slab) as Arc<dyn SlabPort>,
    ));
    let ensure: Arc<dyn PlatformTableEnsurePort> = tbl_engine.clone();
    let platform = PlatformTableClient::new(tbl_engine as Arc<dyn TablePort>, ensure);
    let router = Arc::new(SingleStoreRouter::new(Arc::clone(store)));
    RdbEngine::open(
        router,
        Arc::clone(slab) as Arc<dyn SlabPort>,
        platform,
        None,
        RdbConfig::default(),
    )
}

struct ReopenableHarness {
    _dir: tempfile::TempDir,
    img_path: PathBuf,
    slab: Arc<MemSlab>,
    store: Option<Arc<Store>>,
    engine: Option<Arc<RdbEngine>>,
}

impl ReopenableHarness {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let img_path = dir.path().join("rdb-2845.img");
        let slab = Arc::new(MemSlab::default());
        let store = open_store(&img_path, true);
        let engine = open_engine_on_store(&store, &slab);
        Self {
            _dir: dir,
            img_path,
            slab,
            store: Some(store),
            engine: Some(engine),
        }
    }

    fn engine(&self) -> &Arc<RdbEngine> {
        self.engine.as_ref().expect("engine open")
    }

    fn reopen(&mut self) {
        self.engine = None;
        self.store = None;
        let store = open_store(&self.img_path, false);
        let engine = open_engine_on_store(&store, &self.slab);
        self.store = Some(store);
        self.engine = Some(engine);
    }
}

/// Thin `TablePort` decorator that fires a one-shot hook immediately before
/// a rename publication (`transact_write` or `delete_item`) reaches storage.
struct InterceptingTablePort {
    inner: Arc<TableEngine>,
    before_publish: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl InterceptingTablePort {
    fn new(inner: Arc<TableEngine>) -> Self {
        Self {
            inner,
            before_publish: Mutex::new(None),
        }
    }

    fn arm_once(&self, hook: impl FnOnce() + Send + 'static) {
        *self.before_publish.lock() = Some(Box::new(hook));
    }

    fn fire_if_armed(&self) {
        let hook = self.before_publish.lock().take();
        if let Some(f) = hook {
            f();
        }
    }
}

impl TablePort for InterceptingTablePort {
    fn put_item(&self, req: &PutItemReq) -> model::Result<PutItemResp> {
        self.inner.put_item(req)
    }
    fn get_item(&self, req: &GetItemReq) -> model::Result<GetItemResp> {
        self.inner.get_item(req)
    }
    fn update_item(&self, req: &UpdateItemReq) -> model::Result<UpdateItemResp> {
        self.inner.update_item(req)
    }
    fn delete_item(&self, req: &DeleteItemReq) -> model::Result<DeleteItemResp> {
        self.fire_if_armed();
        self.inner.delete_item(req)
    }
    fn query(&self, req: &QueryReq) -> model::Result<QueryResp> {
        self.inner.query(req)
    }
    fn get_settled_item(&self, req: &GetItemReq) -> model::Result<GetItemResp> {
        self.inner.get_settled_item(req)
    }
    fn query_settled(&self, req: &QueryReq) -> model::Result<QueryResp> {
        self.inner.query_settled(req)
    }
    fn batch_get(&self, req: &BatchGetReq) -> model::Result<BatchGetResp> {
        self.inner.batch_get(req)
    }
    fn batch_write(&self, req: &BatchWriteReq) -> model::Result<BatchWriteResp> {
        self.inner.batch_write(req)
    }
    fn transact_write(&self, req: &TransactWriteReq) -> model::Result<TransactWriteResp> {
        self.fire_if_armed();
        self.inner.transact_write(req)
    }
    fn prepare_transact_item(
        &self,
        req: &PrepareTransactReq,
    ) -> model::Result<PrepareTransactResp> {
        self.inner.prepare_transact_item(req)
    }
    fn commit_transact(&self, req: &CommitTransactReq) -> model::Result<()> {
        self.inner.commit_transact(req)
    }
    fn abort_transact(&self, req: &AbortTransactReq) -> model::Result<()> {
        self.inner.abort_transact(req)
    }
    fn table_metrics(&self, table_id: TableId) -> model::Result<TableMetricsSnapshot> {
        self.inner.table_metrics(table_id)
    }
}

#[tokio::test]
async fn alter_table_add_column_preserves_check_and_foreign_key_across_reopen() {
    let mut h = ReopenableHarness::new();
    let s = RdbSessionContext::default();

    h.engine()
        .execute_statement(&s, "CREATE TABLE parent (id INTEGER PRIMARY KEY)", &[])
        .await
        .unwrap();
    h.engine()
        .execute_statement(&s, "CREATE TABLE child (id INTEGER PRIMARY KEY)", &[])
        .await
        .unwrap();
    h.engine()
        .execute_statement(&s, "INSERT INTO parent (id) VALUES (10)", &[])
        .await
        .unwrap();

    h.engine()
        .execute_statement(
            &s,
            "ALTER TABLE child ADD COLUMN score INTEGER CHECK (score > 0)",
            &[],
        )
        .await
        .unwrap();
    h.engine()
        .execute_statement(
            &s,
            "ALTER TABLE child ADD COLUMN parent_id INTEGER REFERENCES parent(id)",
            &[],
        )
        .await
        .unwrap();

    // Unsupported ADD COLUMN PRIMARY KEY must be rejected before mutating schema.
    let pk_err = h
        .engine()
        .execute_statement(
            &s,
            "ALTER TABLE child ADD COLUMN extra_pk INTEGER PRIMARY KEY",
            &[],
        )
        .await
        .unwrap_err();
    assert_eq!(pk_err.code, RdbErrorCode::FeatureNotSupported);

    h.reopen();

    // Valid insert succeeds.
    h.engine()
        .execute_statement(
            &s,
            "INSERT INTO child (id, score, parent_id) VALUES (1, 5, 10)",
            &[],
        )
        .await
        .unwrap();

    // Negative score must fail CHECK independently.
    let check_err = h
        .engine()
        .execute_statement(
            &s,
            "INSERT INTO child (id, score, parent_id) VALUES (2, -1, 10)",
            &[],
        )
        .await
        .unwrap_err();
    assert_eq!(check_err.code, RdbErrorCode::CheckViolation);

    // Orphan foreign key must fail REFERENCES independently.
    let fk_err = h
        .engine()
        .execute_statement(
            &s,
            "INSERT INTO child (id, score, parent_id) VALUES (3, 7, 999)",
            &[],
        )
        .await
        .unwrap_err();
    assert_eq!(fk_err.code, RdbErrorCode::ForeignKeyViolation);

    let rows = h
        .engine()
        .execute_statement(&s, "SELECT id, score, parent_id FROM child", &[])
        .await
        .unwrap()
        .rows;
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0].values,
        vec![RdbValue::Int4(1), RdbValue::Int4(5), RdbValue::Int4(10)]
    );
}

#[tokio::test]
async fn alter_table_add_column_if_not_exists_is_idempotent_and_duplicate_errors() {
    let h = ReopenableHarness::new();
    let s = RdbSessionContext::default();

    h.engine()
        .execute_statement(&s, "CREATE TABLE items (id INTEGER PRIMARY KEY)", &[])
        .await
        .unwrap();
    h.engine()
        .execute_statement(
            &s,
            "ALTER TABLE items ADD COLUMN code TEXT UNIQUE CHECK (code <> '')",
            &[],
        )
        .await
        .unwrap();

    let db = h
        .engine()
        .catalog()
        .require_database(&s.cluster, &s.database)
        .unwrap();
    let before = h
        .engine()
        .catalog()
        .get_table(db.db_id, "public", "items")
        .unwrap()
        .unwrap();
    let indexes_before = h
        .engine()
        .catalog()
        .list_indexes_for_table(db.db_id, before.table_oid)
        .unwrap();
    assert_eq!(indexes_before.len(), 1);

    // Repeated ADD COLUMN IF NOT EXISTS (exact and normalized case) must be a no-op.
    h.engine()
        .execute_statement(
            &s,
            "ALTER TABLE items ADD COLUMN IF NOT EXISTS code TEXT UNIQUE CHECK (code <> '')",
            &[],
        )
        .await
        .unwrap();
    h.engine()
        .execute_statement(
            &s,
            "ALTER TABLE items ADD COLUMN IF NOT EXISTS \"CODE\" TEXT UNIQUE CHECK (code <> '')",
            &[],
        )
        .await
        .unwrap();

    let after = h
        .engine()
        .catalog()
        .get_table(db.db_id, "public", "items")
        .unwrap()
        .unwrap();
    let indexes_after = h
        .engine()
        .catalog()
        .list_indexes_for_table(db.db_id, before.table_oid)
        .unwrap();
    assert_eq!(after.schema_version, before.schema_version);
    assert_eq!(after.constraints, before.constraints);
    assert_eq!(after.columns, before.columns);
    assert_eq!(indexes_after, indexes_before);

    // Unguarded duplicate still errors.
    let dup_err = h
        .engine()
        .execute_statement(&s, "ALTER TABLE items ADD COLUMN code TEXT", &[])
        .await
        .unwrap_err();
    assert_eq!(dup_err.code, RdbErrorCode::DuplicateObject);

    let after_err = h
        .engine()
        .catalog()
        .get_table(db.db_id, "public", "items")
        .unwrap()
        .unwrap();
    assert_eq!(after_err.schema_version, before.schema_version);
    assert_eq!(after_err.constraints, before.constraints);
    assert_eq!(after_err.columns, before.columns);
}

#[tokio::test]
async fn alter_table_rename_rejects_collisions_and_succeeds_for_free_name() {
    let mut h = ReopenableHarness::new();
    let s = RdbSessionContext::default();

    h.engine()
        .execute_statement(
            &s,
            "CREATE TABLE src (id INTEGER PRIMARY KEY, label TEXT, note TEXT)",
            &[],
        )
        .await
        .unwrap();
    h.engine()
        .execute_statement(
            &s,
            "CREATE TABLE dst (id INTEGER PRIMARY KEY, tag TEXT)",
            &[],
        )
        .await
        .unwrap();
    h.engine()
        .execute_statement(&s, "INSERT INTO src VALUES (1, 'from-src', 'n1')", &[])
        .await
        .unwrap();
    h.engine()
        .execute_statement(&s, "INSERT INTO dst VALUES (10, 'from-dst')", &[])
        .await
        .unwrap();

    let db = h
        .engine()
        .catalog()
        .require_database(&s.cluster, &s.database)
        .unwrap();
    let src_before = h
        .engine()
        .catalog()
        .get_table(db.db_id, "public", "src")
        .unwrap()
        .unwrap();
    let dst_before = h
        .engine()
        .catalog()
        .get_table(db.db_id, "public", "dst")
        .unwrap()
        .unwrap();
    assert_ne!(src_before.table_oid, dst_before.table_oid);

    // Conflicting table renames (exact, normalized case, normalized self) must fail.
    let err = h
        .engine()
        .execute_statement(&s, "ALTER TABLE src RENAME TO dst", &[])
        .await
        .unwrap_err();
    assert_eq!(err.code, RdbErrorCode::DuplicateTable);

    let err = h
        .engine()
        .execute_statement(&s, "ALTER TABLE src RENAME TO \"DST\"", &[])
        .await
        .unwrap_err();
    assert_eq!(err.code, RdbErrorCode::DuplicateTable);

    let err = h
        .engine()
        .execute_statement(&s, "ALTER TABLE src RENAME TO \"SRC\"", &[])
        .await
        .unwrap_err();
    assert_eq!(err.code, RdbErrorCode::DuplicateTable);

    // Conflicting column renames (exact and normalized case) must fail.
    let err = h
        .engine()
        .execute_statement(&s, "ALTER TABLE src RENAME COLUMN label TO note", &[])
        .await
        .unwrap_err();
    assert_eq!(err.code, RdbErrorCode::DuplicateObject);

    let err = h
        .engine()
        .execute_statement(&s, "ALTER TABLE src RENAME COLUMN label TO \"NOTE\"", &[])
        .await
        .unwrap_err();
    assert_eq!(err.code, RdbErrorCode::DuplicateObject);

    h.reopen();

    // Verify both table IDs, column bindings, and rows are intact after reopen.
    let src_after = h
        .engine()
        .catalog()
        .get_table(db.db_id, "public", "src")
        .unwrap()
        .unwrap();
    let dst_after = h
        .engine()
        .catalog()
        .get_table(db.db_id, "public", "dst")
        .unwrap()
        .unwrap();
    assert_eq!(src_after.table_oid, src_before.table_oid);
    assert_eq!(dst_after.table_oid, dst_before.table_oid);
    assert_eq!(src_after.columns, src_before.columns);
    assert_eq!(dst_after.columns, dst_before.columns);

    let src_rows = h
        .engine()
        .execute_statement(&s, "SELECT id, label, note FROM src", &[])
        .await
        .unwrap()
        .rows;
    assert_eq!(src_rows.len(), 1);
    assert_eq!(
        src_rows[0].values,
        vec![
            RdbValue::Int4(1),
            RdbValue::Text("from-src".into()),
            RdbValue::Text("n1".into()),
        ]
    );
    let dst_rows = h
        .engine()
        .execute_statement(&s, "SELECT id, tag FROM dst", &[])
        .await
        .unwrap()
        .rows;
    assert_eq!(dst_rows.len(), 1);
    assert_eq!(
        dst_rows[0].values,
        vec![RdbValue::Int4(10), RdbValue::Text("from-dst".into())]
    );

    // Successful column rename and table rename to free names.
    h.engine()
        .execute_statement(&s, "ALTER TABLE src RENAME COLUMN note TO memo", &[])
        .await
        .unwrap();
    h.engine()
        .execute_statement(&s, "ALTER TABLE src RENAME TO moved_src", &[])
        .await
        .unwrap();

    h.reopen();

    let missing = h
        .engine()
        .execute_statement(&s, "SELECT * FROM src", &[])
        .await
        .unwrap_err();
    assert_eq!(missing.code, RdbErrorCode::UndefinedTable);

    let moved_meta = h
        .engine()
        .catalog()
        .get_table(db.db_id, "public", "moved_src")
        .unwrap()
        .unwrap();
    assert_eq!(moved_meta.table_oid, src_before.table_oid);
    let moved_rows = h
        .engine()
        .execute_statement(&s, "SELECT id, label, memo FROM moved_src", &[])
        .await
        .unwrap()
        .rows;
    assert_eq!(moved_rows.len(), 1);
    assert_eq!(
        moved_rows[0].values,
        vec![
            RdbValue::Int4(1),
            RdbValue::Text("from-src".into()),
            RdbValue::Text("n1".into()),
        ]
    );
    let dst_still = h
        .engine()
        .execute_statement(&s, "SELECT id, tag FROM dst", &[])
        .await
        .unwrap()
        .rows;
    assert_eq!(dst_still.len(), 1);
    assert_eq!(
        dst_still[0].values,
        vec![RdbValue::Int4(10), RdbValue::Text("from-dst".into())]
    );
}

#[tokio::test]
async fn alter_table_rename_does_not_overwrite_destination_claimed_before_publication() {
    let dir = tempfile::tempdir().expect("tempdir");
    let img_path = dir.path().join("rdb-2845-race.img");
    let slab = Arc::new(MemSlab::default());
    let store = open_store(&img_path, true);
    let tbl_engine = Arc::new(TableEngine::new(
        Arc::clone(&store),
        Arc::clone(&slab) as Arc<dyn SlabPort>,
    ));
    let ensure: Arc<dyn PlatformTableEnsurePort> = tbl_engine.clone();

    let interceptor = Arc::new(InterceptingTablePort::new(Arc::clone(&tbl_engine)));
    let platform_primary = PlatformTableClient::new(
        Arc::clone(&interceptor) as Arc<dyn TablePort>,
        ensure.clone(),
    );
    let router_primary = Arc::new(SingleStoreRouter::new(Arc::clone(&store)));
    let primary = RdbEngine::open(
        router_primary,
        Arc::clone(&slab) as Arc<dyn SlabPort>,
        platform_primary,
        None,
        RdbConfig::default(),
    );

    let s = RdbSessionContext::default();
    primary
        .execute_statement(
            &s,
            "CREATE TABLE src (id INTEGER PRIMARY KEY, label TEXT)",
            &[],
        )
        .await
        .unwrap();
    primary
        .execute_statement(&s, "INSERT INTO src VALUES (1, 'from-src')", &[])
        .await
        .unwrap();

    // Open the concurrent engine after seeding `src` so it observes the persisted commit_seq.
    let platform_racer =
        PlatformTableClient::new(Arc::clone(&tbl_engine) as Arc<dyn TablePort>, ensure);
    let router_racer = Arc::new(SingleStoreRouter::new(Arc::clone(&store)));
    let racer = RdbEngine::open(
        router_racer,
        Arc::clone(&slab) as Arc<dyn SlabPort>,
        platform_racer,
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

    // Claim `dst` concurrently right before `ALTER TABLE src RENAME TO dst` publishes.
    let racer_for_hook = Arc::clone(&racer);
    let s_for_hook = s.clone();
    interceptor.arm_once(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            racer_for_hook
                .execute_statement(
                    &s_for_hook,
                    "CREATE TABLE dst (id INTEGER PRIMARY KEY, tag TEXT)",
                    &[],
                )
                .await
                .unwrap();
            racer_for_hook
                .execute_statement(&s_for_hook, "INSERT INTO dst VALUES (99, 'claimed')", &[])
                .await
                .unwrap();
        });
    });

    let rename_res = primary
        .execute_statement(&s, "ALTER TABLE src RENAME TO dst", &[])
        .await;
    assert!(
        rename_res.is_err(),
        "rename must fail when destination was claimed before publication"
    );

    let dst_oid = racer
        .catalog()
        .get_table(db.db_id, "public", "dst")
        .unwrap()
        .unwrap()
        .table_oid;
    assert_ne!(src_oid, dst_oid);

    // Mutate `src` concurrently right before `ALTER TABLE src RENAME TO free_dst` publishes.
    let racer_for_src_hook = Arc::clone(&racer);
    let s_for_src_hook = s.clone();
    interceptor.arm_once(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            racer_for_src_hook
                .execute_statement(
                    &s_for_src_hook,
                    "ALTER TABLE src ADD COLUMN extra TEXT",
                    &[],
                )
                .await
                .unwrap();
        });
    });

    let stale_src_rename = primary
        .execute_statement(&s, "ALTER TABLE src RENAME TO free_dst", &[])
        .await;
    assert!(
        stale_src_rename.is_err(),
        "rename must fail when source changed before publication"
    );

    // Reopen from disk and confirm neither src was removed nor dst overwritten.
    drop(primary);
    drop(racer);
    drop(interceptor);
    drop(tbl_engine);
    drop(store);

    let reopened_store = open_store(&img_path, false);
    let reopened = open_engine_on_store(&reopened_store, &slab);

    let src_meta = reopened
        .catalog()
        .get_table(db.db_id, "public", "src")
        .unwrap()
        .expect("src must remain intact after rejected rename");
    let dst_meta = reopened
        .catalog()
        .get_table(db.db_id, "public", "dst")
        .unwrap()
        .expect("dst must remain intact after rejected rename");
    assert!(
        reopened
            .catalog()
            .get_table(db.db_id, "public", "free_dst")
            .unwrap()
            .is_none(),
        "free_dst must not be created when source preimage check fails"
    );
    assert_eq!(src_meta.table_oid, src_oid);
    assert!(src_meta.column_index("extra").is_some());
    assert_eq!(dst_meta.table_oid, dst_oid);

    let src_rows = reopened
        .execute_statement(&s, "SELECT id, label FROM src", &[])
        .await
        .unwrap()
        .rows;
    assert_eq!(src_rows.len(), 1);
    assert_eq!(
        src_rows[0].values,
        vec![RdbValue::Int4(1), RdbValue::Text("from-src".into())]
    );
    let dst_rows = reopened
        .execute_statement(&s, "SELECT id, tag FROM dst", &[])
        .await
        .unwrap()
        .rows;
    assert_eq!(dst_rows.len(), 1);
    assert_eq!(
        dst_rows[0].values,
        vec![RdbValue::Int4(99), RdbValue::Text("claimed".into())]
    );
}
