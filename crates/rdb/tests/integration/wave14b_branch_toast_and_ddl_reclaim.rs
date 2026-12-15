//! Wave 14B multi-shard (`K = 4`) zero-residual integration tests for:
//! - Item #5: Canonical `crates/branch` SSOT (0 history keys when 0 branches exist) and
//!   branched TOAST `ExtentPtr` lifecycle (zero Use-After-Free across `UPDATE`/`DELETE` + `SlabPort::compact()`
//!   + exact reclamation to 0 on `DROP DATABASE <branch>`).
//! - Item #6: Deterministic bounded-batch prefix & TOAST reclamation for `TRUNCATE TABLE`,
//!   `DROP TABLE`, `DROP SCHEMA CASCADE`, and `DROP DATABASE` (both unbranched and branched).
//! - Item #7: `RdbExtentRootVisitor` complete GC root tracing and `ScopedSlabWrite` / `StagedExtents`
//!   rollback on KV commit failure / transaction abort.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use branch::keys as bkeys;
use bytes::Bytes;
use contracts::{
    rdb::{RdbPort, RdbSessionContext, RdbValue},
    slab::{
        Codec, CompactReport, ContentId, ExtentPtr, ExtentRootDomain, ExtentRootVisitor, SlabId,
        SlabPort, TracedExtentRoot,
    },
    table::{
        EnsurePlatformTablesReply, EnsurePlatformTablesRequest, EnsuredPlatformTable,
        PlatformTableClient, PlatformTableEnsurePort, TableId, TableName, TablePort,
    },
};
use model::{Error, Result, cdc::Sketch};
use parking_lot::Mutex;
use rdb::{RdbConfig, RdbEngine, RdbExtentRootVisitor, RdbStoreRouter};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    sync::Arc,
};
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

/// Compaction-aware reference-counted in-memory `SlabPort` test double.
///
/// Tracks `live` extents (refcount > 0) and `dead` (refcount == 0, awaiting `compact()`).
/// `compact()` physically purges all `dead` extents, and `get()` rejects both evicted and
/// zero-ref extents with `Error::NotFound` so any Use-After-Free fails deterministically.
#[derive(Default)]
struct CompactingCountingSlab {
    pins: contracts::test_support::TestPins,
    live: Mutex<BTreeMap<u32, (Bytes, usize)>>,
    dead: Mutex<BTreeMap<u32, Bytes>>,
    applied_tokens: Mutex<std::collections::HashSet<[u8; 32]>>,
    fail_idempotent: std::sync::atomic::AtomicBool,
    next_off: Mutex<u32>,
}

impl CompactingCountingSlab {
    fn live_refs(&self) -> usize {
        self.live.lock().values().map(|(_, refs)| *refs).sum()
    }

    fn live_offsets(&self) -> BTreeSet<u32> {
        self.live.lock().keys().copied().collect()
    }

    fn dead_count(&self) -> usize {
        self.dead.lock().len()
    }
}

impl SlabPort for CompactingCountingSlab {
    contracts::test_slab_acquisitions!();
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
        if let Some((_, refs)) = live.get_mut(&ptr.byte_offset) {
            *refs = refs.saturating_sub(1);
            if *refs == 0
                && let Some((bytes, _)) = live.remove(&ptr.byte_offset)
            {
                self.dead.lock().insert(ptr.byte_offset, bytes);
            }
        }
        Ok(())
    }

    fn release_idempotent_batch(&self, items: &[([u8; 32], ExtentPtr)]) -> Result<()> {
        if self
            .fail_idempotent
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(Error::OutcomeUnknown(
                "injected crash before draining RDB release intents".into(),
            ));
        }
        let mut tokens = self.applied_tokens.lock();
        let mut to_release = Vec::new();
        for &(tok, ptr) in items {
            if tokens.insert(tok) {
                to_release.push(ptr);
            }
        }
        drop(tokens);
        for ptr in to_release {
            self.release(&ptr)?;
        }
        Ok(())
    }

    fn compact(&self) -> Result<CompactReport> {
        let mut dead = self.dead.lock();
        let bytes: u64 = dead.values().map(|b| b.len() as u64).sum();
        let count = dead.len();
        dead.clear();
        Ok(CompactReport {
            compacted_slabs: count,
            reclaimed_bytes: bytes,
            ..CompactReport::default()
        })
    }
}

/// 4-shard deterministic `RdbStoreRouter` (`K = 4` independent `volume::Store` instances).
struct FourShardRouter {
    stores: Vec<Arc<Store>>,
}

impl RdbStoreRouter for FourShardRouter {
    fn store_for_shard(&self, shard_key: &[u8]) -> Result<Arc<Store>> {
        let hash = blake3::hash(shard_key);
        let idx = (hash.as_bytes()[0] as usize) % self.stores.len();
        Ok(Arc::clone(&self.stores[idx]))
    }

    fn all_stores(&self) -> Vec<Arc<Store>> {
        self.stores.clone()
    }
}

struct MultiShardFixture {
    _dir: tempfile::TempDir,
    stores: Vec<Arc<Store>>,
    router: Arc<dyn RdbStoreRouter>,
    slab: Arc<CompactingCountingSlab>,
    engine: Arc<RdbEngine>,
}

impl MultiShardFixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut stores = Vec::with_capacity(4);
        for i in 0..4 {
            let img = dir.path().join(format!("shard-{i}.img"));
            let group = Group::create_image(&img, 32 << 20).unwrap();
            stores.push(Arc::new(Store::new(group, Limits::default()).unwrap()));
        }
        // Catalog lives on its own dedicated platform table store so RDB shard scans remain clean.
        let cat_img = dir.path().join("catalog.img");
        let cat_store = Arc::new(
            Store::new(
                Group::create_image(&cat_img, 32 << 20).unwrap(),
                Limits::default(),
            )
            .unwrap(),
        );
        let cat_slab = Arc::new(CompactingCountingSlab::default());
        let tbl_engine = Arc::new(TableEngine::new(
            cat_store,
            cat_slab as Arc<dyn SlabPort>,
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        ));
        let ensure: Arc<dyn PlatformTableEnsurePort> =
            Arc::new(LocalEnsure(Arc::clone(&tbl_engine)));
        let platform = PlatformTableClient::new(tbl_engine as Arc<dyn TablePort>, ensure);

        let slab = Arc::new(CompactingCountingSlab::default());
        let router: Arc<dyn RdbStoreRouter> = Arc::new(FourShardRouter {
            stores: stores.clone(),
        });
        let engine = RdbEngine::open(
            Arc::clone(&router),
            Arc::clone(&slab) as Arc<dyn SlabPort>,
            platform,
            None,
            RdbConfig::default(),
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        );
        Self {
            _dir: dir,
            stores,
            router,
            slab,
            engine,
        }
    }

    fn session(db: &str) -> RdbSessionContext {
        RdbSessionContext {
            cluster: "default".into(),
            database: db.into(),
            schema: "public".into(),
            user: "postgres".into(),
            ..RdbSessionContext::default()
        }
    }

    fn count_keys_with_prefix(&self, prefix: &[u8]) -> usize {
        let mut total = 0usize;
        for store in &self.stores {
            let snap = store.snapshot().unwrap();
            if !snap.may_contain_prefix(prefix) {
                continue;
            }
            let mut cursor: Option<Vec<u8>> = None;
            loop {
                let page = snap
                    .scan_prefix(prefix, cursor.as_deref(), volume::tree::MAX_SCAN)
                    .unwrap();
                if page.entries.is_empty() {
                    break;
                }
                let len = page.entries.len();
                cursor = page.entries.last().map(|(k, _)| k.clone());
                total += len;
                if len < volume::tree::MAX_SCAN {
                    break;
                }
            }
        }
        total
    }
}

fn toast_payload(tag: &str, bytes: usize) -> String {
    let mut s = String::with_capacity(bytes + tag.len() + 4);
    s.push_str(tag);
    s.push(':');
    while s.len() < bytes {
        s.push_str("0123456789abcdef");
    }
    s.truncate(bytes);
    s
}

#[tokio::test]
async fn main_writes_zero_history_keys_when_zero_branches_active() {
    let f = MultiShardFixture::new();
    let sess = MultiShardFixture::session("postgres");

    f.engine
        .execute_statement(
            &sess,
            "CREATE TABLE docs (id INT PRIMARY KEY, body TEXT NOT NULL)",
            &[],
        )
        .await
        .unwrap();
    f.engine
        .execute_statement(&sess, "CREATE INDEX docs_id_idx ON docs (id)", &[])
        .await
        .unwrap();

    let v1 = toast_payload("v1", 8192);
    let v2 = toast_payload("v2", 9216);
    f.engine
        .execute_statement(
            &sess,
            &format!("INSERT INTO docs (id, body) VALUES (1, '{v1}')"),
            &[],
        )
        .await
        .unwrap();
    assert_eq!(f.slab.live_refs(), 1);

    // Update and delete with 0 active branches: must write 0 branch history/ts keys and release TOAST immediately.
    f.engine
        .execute_statement(
            &sess,
            &format!("UPDATE docs SET body = '{v2}' WHERE id = 1"),
            &[],
        )
        .await
        .unwrap();
    assert_eq!(f.slab.live_refs(), 1);
    assert_eq!(f.count_keys_with_prefix(bkeys::HIST), 0);
    assert_eq!(f.count_keys_with_prefix(bkeys::HIST_GEN), 0);
    assert_eq!(f.count_keys_with_prefix(bkeys::TS), 0);
    assert_eq!(f.count_keys_with_prefix(bkeys::PIN), 0);
    assert_eq!(f.count_keys_with_prefix(bkeys::OVERLAY), 0);

    f.engine
        .execute_statement(&sess, "DELETE FROM docs WHERE id = 1", &[])
        .await
        .unwrap();
    let report = f.slab.compact().unwrap();
    assert_eq!(f.slab.live_refs(), 0);
    assert_eq!(f.slab.dead_count(), 0);
    assert!(report.compacted_slabs >= 2);
    assert_eq!(f.count_keys_with_prefix(bkeys::HIST), 0);
    assert_eq!(f.count_keys_with_prefix(bkeys::HIST_GEN), 0);
    assert_eq!(f.count_keys_with_prefix(bkeys::TS), 0);
}

#[tokio::test]
async fn branched_toast_survives_main_update_delete_and_slab_compact_then_reclaims_on_drop() {
    let f = MultiShardFixture::new();
    let main_sess = MultiShardFixture::session("postgres");

    f.engine
        .execute_statement(
            &main_sess,
            "CREATE TABLE articles (id INT PRIMARY KEY, body TEXT NOT NULL)",
            &[],
        )
        .await
        .unwrap();

    let orig_1 = toast_payload("orig-row-1", 10_240);
    let orig_2 = toast_payload("orig-row-2", 10_240);
    f.engine
        .execute_statement(
            &main_sess,
            &format!("INSERT INTO articles (id, body) VALUES (1, '{orig_1}'), (2, '{orig_2}')"),
            &[],
        )
        .await
        .unwrap();
    assert_eq!(f.slab.live_refs(), 2);

    // 0ms COW branch: `dev` from `postgres`.
    f.engine
        .execute_statement(&main_sess, "CREATE DATABASE dev TEMPLATE postgres", &[])
        .await
        .unwrap();
    let dev_sess = MultiShardFixture::session("dev");

    // Mutate & delete >= 4 KiB TOAST rows on `main`, then compact SlabPort!
    let main_new_1 = toast_payload("main-updated-1", 10_240);
    f.engine
        .execute_statement(
            &main_sess,
            &format!("UPDATE articles SET body = '{main_new_1}' WHERE id = 1"),
            &[],
        )
        .await
        .unwrap();
    f.engine
        .execute_statement(&main_sess, "DELETE FROM articles WHERE id = 2", &[])
        .await
        .unwrap();

    // Compact must NOT reclaim the pre-image TOAST extents pinned by `dev`!
    let mid_compact = f.slab.compact().unwrap();
    assert_eq!(mid_compact.compacted_slabs, 0);
    assert_eq!(
        f.slab.live_refs(),
        3,
        "2 pinned pre-image TOAST extents + 1 updated live main TOAST extent must remain pinned"
    );

    // `dev` must still read BOTH original intact >= 4 KiB TOAST values (zero Use-After-Free!).
    let dev_rows = f
        .engine
        .execute_statement(&dev_sess, "SELECT id, body FROM articles ORDER BY id", &[])
        .await
        .unwrap();
    assert_eq!(dev_rows.rows.len(), 2);
    assert_eq!(dev_rows.rows[0].values[1], RdbValue::Text(orig_1.clone()));
    assert_eq!(dev_rows.rows[1].values[1], RdbValue::Text(orig_2.clone()));

    // Branch mutations on `dev` must NOT release main-owned TOAST extents!
    let dev_new_1 = toast_payload("dev-custom-1", 10_240);
    f.engine
        .execute_statement(
            &dev_sess,
            &format!("UPDATE articles SET body = '{dev_new_1}' WHERE id = 1"),
            &[],
        )
        .await
        .unwrap();
    f.engine
        .execute_statement(&dev_sess, "DELETE FROM articles WHERE id = 2", &[])
        .await
        .unwrap();
    let _ = f.slab.compact().unwrap();

    // `main` must still read its own updated TOAST row cleanly.
    let main_rows = f
        .engine
        .execute_statement(&main_sess, "SELECT id, body FROM articles ORDER BY id", &[])
        .await
        .unwrap();
    assert_eq!(main_rows.rows.len(), 1);
    assert_eq!(
        main_rows.rows[0].values[1],
        RdbValue::Text(main_new_1.clone())
    );

    // Dropping `dev` must delete branch overlay + pin + prune `\x82branch_hi2/` and release
    // ALL branch-owned and pinned pre-image TOAST extents!
    f.engine
        .execute_statement(&main_sess, "DROP DATABASE dev", &[])
        .await
        .unwrap();
    let drop_compact = f.slab.compact().unwrap();
    assert_eq!(drop_compact.compacted_slabs, 3);
    assert_eq!(
        f.slab.live_refs(),
        1,
        "only main's live row 1 TOAST remains"
    );
    assert_eq!(f.count_keys_with_prefix(bkeys::HIST), 0);
    assert_eq!(f.count_keys_with_prefix(bkeys::HIST_GEN), 0);
    assert_eq!(f.count_keys_with_prefix(bkeys::TS), 0);
    assert_eq!(f.count_keys_with_prefix(bkeys::PIN), 0);
    assert_eq!(f.count_keys_with_prefix(bkeys::OVERLAY), 0);
    assert_eq!(f.count_keys_with_prefix(bkeys::META), 0);

    // Deleting the final row on `main` must drop live_refs all the way to 0!
    f.engine
        .execute_statement(&main_sess, "DELETE FROM articles WHERE id = 1", &[])
        .await
        .unwrap();
    let _ = f.slab.compact().unwrap();
    assert_eq!(f.slab.live_refs(), 0);
}

#[tokio::test]
async fn ddl_reclamation_zero_residual_keys_and_toast_across_four_shards() {
    let f = MultiShardFixture::new();
    let sess = MultiShardFixture::session("postgres");

    f.engine
        .execute_statement(&sess, "CREATE EXTENSION vector", &[])
        .await
        .unwrap();

    // 1. TRUNCATE TABLE RESTART IDENTITY (rows + BTree index + HNSW vector index + SERIAL + TOAST)
    f.engine
        .execute_statement(
            &sess,
            "CREATE TABLE items (id SERIAL PRIMARY KEY, tag TEXT, body TEXT, emb VECTOR(3))",
            &[],
        )
        .await
        .unwrap();
    f.engine
        .execute_statement(&sess, "CREATE INDEX items_tag_idx ON items (tag)", &[])
        .await
        .unwrap();
    f.engine
        .execute_statement(
            &sess,
            "CREATE INDEX items_emb_idx ON items USING hnsw (emb vector_l2_ops)",
            &[],
        )
        .await
        .unwrap();

    for i in 1..=5 {
        let payload = toast_payload(&format!("trunc-{i}"), 6144);
        f.engine
            .execute_statement(
                &sess,
                &format!(
                    "INSERT INTO items (tag, body, emb) VALUES ('t{i}', '{payload}', '[{i}.0, 1.0, 0.0]')"
                ),
                &[],
            )
            .await
            .unwrap();
    }
    assert!(f.slab.live_refs() >= 5);

    f.engine
        .execute_statement(&sess, "TRUNCATE TABLE items RESTART IDENTITY", &[])
        .await
        .unwrap();
    let _ = f.slab.compact().unwrap();
    assert_eq!(f.count_keys_with_prefix(b"\x83rdb/r"), 0);
    assert_eq!(f.count_keys_with_prefix(b"\x83rdb/i"), 0);
    assert_eq!(f.count_keys_with_prefix(b"\x83rdb/q"), 0);

    // Next insert must restart SERIAL identity at 1.
    let after_trunc = toast_payload("after-trunc", 6144);
    f.engine
        .execute_statement(
            &sess,
            &format!(
                "INSERT INTO items (tag, body, emb) VALUES ('restarted', '{after_trunc}', '[1.0, 0.0, 0.0]')"
            ),
            &[],
        )
        .await
        .unwrap();
    let res = f
        .engine
        .execute_statement(&sess, "SELECT id FROM items", &[])
        .await
        .unwrap();
    assert_eq!(res.rows.len(), 1);
    assert_eq!(res.rows[0].values[0], RdbValue::Int4(1));

    // 2. DROP TABLE -> 0 residual row, index, sequence, vector keys AND 0 leaked slab refs!
    f.engine
        .execute_statement(&sess, "DROP TABLE items", &[])
        .await
        .unwrap();
    let _ = f.slab.compact().unwrap();
    assert_eq!(f.count_keys_with_prefix(b"\x83rdb/r"), 0);
    assert_eq!(f.count_keys_with_prefix(b"\x83rdb/i"), 0);
    assert_eq!(f.count_keys_with_prefix(b"\x83rdb/q"), 0);
    assert_eq!(f.count_keys_with_prefix(b"\x83rdb/v"), 0);
    assert_eq!(f.slab.live_refs(), 0);

    // 3. DROP SCHEMA CASCADE across multiple tables (spanning multiple shards)
    f.engine
        .execute_statement(&sess, "CREATE SCHEMA analytics", &[])
        .await
        .unwrap();
    for t in 1..=6 {
        f.engine
            .execute_statement(
                &sess,
                &format!(
                    "CREATE TABLE analytics.tbl_{t} (id SERIAL PRIMARY KEY, k TEXT, body TEXT)"
                ),
                &[],
            )
            .await
            .unwrap();
        f.engine
            .execute_statement(
                &sess,
                &format!("CREATE INDEX tbl_{t}_k_idx ON analytics.tbl_{t} (k)"),
                &[],
            )
            .await
            .unwrap();
        let body = toast_payload(&format!("schema-tbl-{t}"), 5120);
        f.engine
            .execute_statement(
                &sess,
                &format!("INSERT INTO analytics.tbl_{t} (k, body) VALUES ('k{t}', '{body}')"),
                &[],
            )
            .await
            .unwrap();
    }
    assert_eq!(f.slab.live_refs(), 6);

    f.engine
        .execute_statement(&sess, "DROP SCHEMA analytics CASCADE", &[])
        .await
        .unwrap();
    let _ = f.slab.compact().unwrap();
    assert_eq!(f.count_keys_with_prefix(b"\x83rdb/r"), 0);
    assert_eq!(f.count_keys_with_prefix(b"\x83rdb/i"), 0);
    assert_eq!(f.count_keys_with_prefix(b"\x83rdb/q"), 0);
    assert_eq!(f.slab.live_refs(), 0);

    // 4. DROP DATABASE -> 0 residual keys & 0 leaked slab refs across all 4 shards!
    f.engine
        .execute_statement(&sess, "CREATE DATABASE appdb", &[])
        .await
        .unwrap();
    let app_sess = MultiShardFixture::session("appdb");
    for t in 1..=6 {
        f.engine
            .execute_statement(
                &app_sess,
                &format!("CREATE TABLE t_{t} (id SERIAL PRIMARY KEY, name TEXT, body TEXT)"),
                &[],
            )
            .await
            .unwrap();
        f.engine
            .execute_statement(
                &app_sess,
                &format!("CREATE INDEX t_{t}_name_idx ON t_{t} (name)"),
                &[],
            )
            .await
            .unwrap();
        let body = toast_payload(&format!("appdb-{t}"), 5120);
        f.engine
            .execute_statement(
                &app_sess,
                &format!("INSERT INTO t_{t} (name, body) VALUES ('n{t}', '{body}')"),
                &[],
            )
            .await
            .unwrap();
    }
    assert_eq!(f.slab.live_refs(), 6);

    f.engine
        .execute_statement(&sess, "DROP DATABASE appdb", &[])
        .await
        .unwrap();
    let _ = f.slab.compact().unwrap();
    assert_eq!(f.count_keys_with_prefix(b"\x83rdb/r"), 0);
    assert_eq!(f.count_keys_with_prefix(b"\x83rdb/i"), 0);
    assert_eq!(f.count_keys_with_prefix(b"\x83rdb/q"), 0);
    assert_eq!(f.count_keys_with_prefix(b"\x83rdb/v"), 0);
    assert_eq!(f.slab.live_refs(), 0);
}

#[tokio::test]
async fn ddl_truncate_and_drop_table_preserve_active_branch_toast_until_branch_drop() {
    let f = MultiShardFixture::new();
    let main_sess = MultiShardFixture::session("postgres");

    f.engine
        .execute_statement(
            &main_sess,
            "CREATE TABLE t_trunc (id INT PRIMARY KEY, body TEXT)",
            &[],
        )
        .await
        .unwrap();
    f.engine
        .execute_statement(
            &main_sess,
            "CREATE TABLE t_drop (id INT PRIMARY KEY, body TEXT)",
            &[],
        )
        .await
        .unwrap();

    let p_trunc = toast_payload("keep-trunc", 8192);
    let p_drop = toast_payload("keep-drop", 8192);
    f.engine
        .execute_statement(
            &main_sess,
            &format!("INSERT INTO t_trunc VALUES (1, '{p_trunc}')"),
            &[],
        )
        .await
        .unwrap();
    f.engine
        .execute_statement(
            &main_sess,
            &format!("INSERT INTO t_drop VALUES (1, '{p_drop}')"),
            &[],
        )
        .await
        .unwrap();

    f.engine
        .execute_statement(&main_sess, "CREATE DATABASE snap_br TEMPLATE postgres", &[])
        .await
        .unwrap();
    let br_sess = MultiShardFixture::session("snap_br");

    // TRUNCATE & DROP TABLE on main while `snap_br` is active!
    f.engine
        .execute_statement(&main_sess, "TRUNCATE TABLE t_trunc", &[])
        .await
        .unwrap();
    f.engine
        .execute_statement(&main_sess, "DROP TABLE t_drop", &[])
        .await
        .unwrap();
    let _ = f.slab.compact().unwrap();

    // `snap_br` MUST still read BOTH intact TOAST rows!
    let r1 = f
        .engine
        .execute_statement(&br_sess, "SELECT body FROM t_trunc WHERE id = 1", &[])
        .await
        .unwrap();
    assert_eq!(r1.rows[0].values[0], RdbValue::Text(p_trunc));
    let r2 = f
        .engine
        .execute_statement(&br_sess, "SELECT body FROM t_drop WHERE id = 1", &[])
        .await
        .unwrap();
    assert_eq!(r2.rows[0].values[0], RdbValue::Text(p_drop));

    // Dropping `snap_br` reclaims all retained pre-image history & TOAST extents to 0!
    f.engine
        .execute_statement(&main_sess, "DROP DATABASE snap_br", &[])
        .await
        .unwrap();
    let _ = f.slab.compact().unwrap();
    assert_eq!(f.count_keys_with_prefix(bkeys::HIST), 0);
    assert_eq!(f.count_keys_with_prefix(bkeys::HIST_GEN), 0);
    assert_eq!(f.count_keys_with_prefix(bkeys::PIN), 0);
    assert_eq!(f.slab.live_refs(), 0);
}

#[tokio::test]
async fn rdb_extent_root_visitor_traces_all_live_extents_and_tx_rollback_leaks_zero() {
    let f = MultiShardFixture::new();
    let main_sess = MultiShardFixture::session("postgres");

    f.engine
        .execute_statement(
            &main_sess,
            "CREATE TABLE blobs (id INT PRIMARY KEY, body TEXT NOT NULL)",
            &[],
        )
        .await
        .unwrap();

    let p1 = toast_payload("root-1", 8192);
    let p2 = toast_payload("root-2", 8192);
    f.engine
        .execute_statement(
            &main_sess,
            &format!("INSERT INTO blobs VALUES (1, '{p1}')"),
            &[],
        )
        .await
        .unwrap();
    f.engine
        .execute_statement(&main_sess, "CREATE DATABASE br1 TEMPLATE postgres", &[])
        .await
        .unwrap();
    let br_sess = MultiShardFixture::session("br1");
    f.engine
        .execute_statement(
            &main_sess,
            &format!("UPDATE blobs SET body = '{p2}' WHERE id = 1"),
            &[],
        )
        .await
        .unwrap();
    let p3 = toast_payload("branch-only-3", 8192);
    f.engine
        .execute_statement(
            &br_sess,
            &format!("INSERT INTO blobs VALUES (2, '{p3}')"),
            &[],
        )
        .await
        .unwrap();

    // Verify `RdbExtentRootVisitor` traces 100% of live slab offsets (main + history + branch overlay).
    let visitor = RdbExtentRootVisitor::new(Arc::clone(&f.router));
    assert_eq!(visitor.domain(), ExtentRootDomain::Rdb);
    let mut traced_offsets = BTreeSet::new();
    visitor
        .visit_extent_roots(None, &mut |root: TracedExtentRoot| {
            assert_eq!(root.domain, ExtentRootDomain::Rdb);
            traced_offsets.insert(root.ptr.byte_offset);
            Ok(())
        })
        .unwrap();
    assert_eq!(
        traced_offsets,
        f.slab.live_offsets(),
        "RdbExtentRootVisitor must trace 100% of live TOAST extents (main, history, and branch overlay)"
    );
    let live_before_abort = f.slab.live_refs();

    // Interactive transaction rollback + savepoint rollback must release staged TOAST via `StagedExtents` RAII!
    let begin = f
        .engine
        .execute_statement(&main_sess, "BEGIN", &[])
        .await
        .unwrap();
    let tx_sess = RdbSessionContext {
        tx_id: begin.tx_id,
        ..main_sess.clone()
    };
    let aborted_payload = toast_payload("aborted-toast", 8192);
    f.engine
        .execute_statement(
            &tx_sess,
            &format!("INSERT INTO blobs VALUES (99, '{aborted_payload}')"),
            &[],
        )
        .await
        .unwrap();
    f.engine
        .execute_statement(&tx_sess, "ROLLBACK", &[])
        .await
        .unwrap();
    let _ = f.slab.compact().unwrap();
    assert_eq!(
        f.slab.live_refs(),
        live_before_abort,
        "ROLLBACK must release 100% of staged TOAST extents via StagedExtents RAII guard"
    );
}

#[tokio::test]
async fn interrupted_rdb_branch_cleanup_recovers_durable_release_intents() {
    let f = MultiShardFixture::new();
    let main_sess = MultiShardFixture::session("postgres");

    f.engine
        .execute_statement(
            &main_sess,
            "CREATE TABLE docs (id INT PRIMARY KEY, body TEXT NOT NULL)",
            &[],
        )
        .await
        .unwrap();
    let payload = toast_payload("durable-intent-rdb", 8192);
    f.engine
        .execute_statement(
            &main_sess,
            &format!("INSERT INTO docs (id, body) VALUES (1, '{payload}')"),
            &[],
        )
        .await
        .unwrap();
    assert_eq!(f.slab.live_refs(), 1);

    f.engine
        .execute_statement(&main_sess, "CREATE DATABASE feat TEMPLATE postgres", &[])
        .await
        .unwrap();
    let feat_sess = MultiShardFixture::session("feat");
    let branch_payload = toast_payload("branch-only-toast", 8192);
    f.engine
        .execute_statement(
            &feat_sess,
            &format!("INSERT INTO docs (id, body) VALUES (2, '{branch_payload}')"),
            &[],
        )
        .await
        .unwrap();
    assert_eq!(f.slab.live_refs(), 2);

    // Inject crash after KV deletion commits during `DROP DATABASE feat` (before slab release drains).
    f.slab
        .fail_idempotent
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let drop_res = f
        .engine
        .execute_statement(&main_sess, "DROP DATABASE feat", &[])
        .await;
    assert!(
        drop_res.is_err(),
        "DROP DATABASE must surface injected slab release fault"
    );
    // Branch-only TOAST ref is still held until recovery drains durable release intents.
    assert_eq!(f.slab.live_refs(), 2);

    // Recover after restart: clear fault and drain intents across all 4 shards.
    f.slab
        .fail_idempotent
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let mut drained = 0usize;
    for store in f.router.all_stores() {
        drained +=
            rdb::storage::branch_io::drain_rdb_release_intents(&store, f.slab.as_ref()).unwrap();
        assert_eq!(
            rdb::storage::branch_io::drain_rdb_release_intents(&store, f.slab.as_ref()).unwrap(),
            0
        );
    }
    assert_eq!(drained, 1);
    assert_eq!(
        f.slab.live_refs(),
        1,
        "recovered branch cleanup must release exact 1 branch-only TOAST ref"
    );
    for store in f.router.all_stores() {
        assert!(
            store
                .snapshot()
                .unwrap()
                .scan_prefix(
                    contracts::slab::release_intent::RELEASE_INTENT_PREFIX,
                    None,
                    16,
                )
                .unwrap()
                .entries
                .is_empty()
        );
    }
}

fn find_store_with_rdb_history(f: &MultiShardFixture) -> Arc<Store> {
    let mut rdb_hist_pfx = Vec::from(bkeys::HIST);
    rdb_hist_pfx.extend_from_slice(contracts::storage::RDB_DATA_PREFIX);
    f.router
        .all_stores()
        .into_iter()
        .find(|s| {
            let snap = s.snapshot().unwrap();
            snap.may_contain_prefix(&rdb_hist_pfx)
                && !snap
                    .scan_prefix(&rdb_hist_pfx, None, 1)
                    .unwrap()
                    .entries
                    .is_empty()
        })
        .expect("expected one shard store containing RDB branch history")
}

fn delete_all_prefix(store: &Store, prefix: &[u8]) {
    loop {
        let snap = store.snapshot().unwrap();
        if !snap.may_contain_prefix(prefix) {
            return;
        }
        let page = snap.scan_prefix(prefix, None, 128).unwrap();
        if page.entries.is_empty() {
            return;
        }
        let keys: Vec<Vec<u8>> = page.entries.iter().map(|(k, _)| k.clone()).collect();
        drop(page);
        drop(snap);
        let ops: Vec<volume::KvOp<'_>> = keys
            .iter()
            .map(|k| volume::KvOp::Delete(k.as_slice()))
            .collect();
        store
            .commit_kv_ops(&ops, volume::DEFAULT_KV_COMMIT_TIMEOUT)
            .unwrap();
    }
}

#[tokio::test]
async fn backfill_racing_rdb_history_gc_on_shared_shard_leaves_zero_orphaned_index_or_toast() {
    let f = MultiShardFixture::new();
    let main_sess = MultiShardFixture::session("postgres");

    f.engine
        .execute_statement(
            &main_sess,
            "CREATE TABLE race_docs (id INT PRIMARY KEY, body TEXT NOT NULL)",
            &[],
        )
        .await
        .unwrap();

    let v1 = toast_payload("race-v1", 8192);
    let v2 = toast_payload("race-v2", 8192);
    f.engine
        .execute_statement(
            &main_sess,
            &format!("INSERT INTO race_docs VALUES (1, '{v1}')"),
            &[],
        )
        .await
        .unwrap();
    f.engine
        .execute_statement(&main_sess, "CREATE DATABASE br_race TEMPLATE postgres", &[])
        .await
        .unwrap();
    // Updating `main` while `br_race` is active captures `v1` (with its TOAST pointer) in `_hist`.
    f.engine
        .execute_statement(
            &main_sess,
            &format!("UPDATE race_docs SET body = '{v2}' WHERE id = 1"),
            &[],
        )
        .await
        .unwrap();
    assert_eq!(f.slab.live_refs(), 2);

    let shard = find_store_with_rdb_history(&f);
    // Remove branch pin + clear `HIST_GEN` + delete `HIST_GEN_MARKER` to simulate a legacy
    // unbackfilled shared shard where RDB history GC is eligible to delete the RDB pre-image.
    delete_all_prefix(&shard, bkeys::PIN);
    delete_all_prefix(&shard, bkeys::HIST_GEN);
    shard
        .commit_kv_ops(
            &[volume::KvOp::Delete(bkeys::HIST_GEN_MARKER)],
            volume::DEFAULT_KV_COMMIT_TIMEOUT,
        )
        .unwrap();

    // Direction A: Backfill plans first and pauses inside commit while RDB history GC arrives on
    // another thread. Serialization via `history_maintenance_lock` must prevent RDB GC from
    // deleting between planning and commit (which would otherwise resurrect an orphaned `hist_gen/`).
    let (commit_entered_tx, commit_entered_rx) = std::sync::mpsc::channel();
    let shard_gc = Arc::clone(&shard);
    let slab_gc = Arc::clone(&f.slab);
    let gc_handle = std::thread::spawn(move || {
        commit_entered_rx.recv().unwrap();
        rdb::storage::branch_io::prune_unpinned_rdb_history(&shard_gc, slab_gc.as_ref()).unwrap()
    });

    let hist_lock = branch::history_maintenance_lock(&shard);
    let before_waiters = hist_lock.contended_waiters();
    let step = branch::backfill_history_index_step_with(&shard, 32, |ops| {
        commit_entered_tx.send(()).unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while hist_lock.contended_waiters() == before_waiters {
            assert!(
                std::time::Instant::now() < deadline,
                "expected RDB history GC to contend on branch::history_maintenance_lock"
            );
            std::thread::yield_now();
        }
        let kv_ops: Vec<volume::KvOp<'_>> = ops
            .iter()
            .map(|op| match op {
                branch::BackfillOp::Put(k, v) => volume::KvOp::Put(k.as_slice(), v.as_slice()),
                branch::BackfillOp::Delete(k) => volume::KvOp::Delete(k.as_slice()),
            })
            .collect();
        shard.commit_kv_ops(&kv_ops, volume::DEFAULT_KV_COMMIT_TIMEOUT)
    })
    .unwrap();
    assert!(step.finished);

    let pruned = gc_handle.join().expect("RDB GC thread must not panic");
    assert!(pruned >= 1);

    let snap = shard.snapshot().unwrap();
    assert!(branch::is_history_index_ready(&snap).unwrap());
    assert!(
        branch::changed_since(&snap, None, 0, None, 64)
            .unwrap()
            .keys
            .is_empty(),
        "zero orphaned hist_gen entries may remain after racing backfill and RDB GC"
    );
    drop(snap);
    assert_eq!(f.count_keys_with_prefix(bkeys::HIST), 0);
    assert_eq!(f.count_keys_with_prefix(bkeys::HIST_GEN), 0);
    assert_eq!(
        f.slab.live_refs(),
        1,
        "only live main row v2 TOAST ref must remain"
    );

    let _ = f.slab.compact().unwrap();
    let got = f
        .engine
        .execute_statement(&main_sess, "SELECT body FROM race_docs WHERE id = 1", &[])
        .await
        .unwrap();
    assert_eq!(got.rows[0].values[0], RdbValue::Text(v2));
}

#[tokio::test]
async fn pool_gc_before_rdb_gc_on_shared_shard_preserves_rdb_toast_release_intent() {
    let f = MultiShardFixture::new();
    let main_sess = MultiShardFixture::session("postgres");

    f.engine
        .execute_statement(
            &main_sess,
            "CREATE TABLE shared_gc (id INT PRIMARY KEY, body TEXT NOT NULL)",
            &[],
        )
        .await
        .unwrap();

    let v1 = toast_payload("shared-v1", 8192);
    let v2 = toast_payload("shared-v2", 8192);
    f.engine
        .execute_statement(
            &main_sess,
            &format!("INSERT INTO shared_gc VALUES (1, '{v1}')"),
            &[],
        )
        .await
        .unwrap();
    f.engine
        .execute_statement(
            &main_sess,
            "CREATE DATABASE br_shared TEMPLATE postgres",
            &[],
        )
        .await
        .unwrap();
    f.engine
        .execute_statement(
            &main_sess,
            &format!("UPDATE shared_gc SET body = '{v2}' WHERE id = 1"),
            &[],
        )
        .await
        .unwrap();
    assert_eq!(f.slab.live_refs(), 2);

    let shard = find_store_with_rdb_history(&f);
    // Add Pool-owned history entries on the exact same shared shard store, then drop branch pin.
    let (pool_hk1, pool_hgk1) = bkeys::branch_hist_pair_keys(b"ns1/pool-1", 10).unwrap();
    let (pool_hk2, pool_hgk2) = bkeys::branch_hist_pair_keys(b"ns1/pool-2", 11).unwrap();
    let pool_val = bkeys::encode_live_value(b"pool-v0").unwrap();
    shard
        .commit_kv_ops(
            &[
                volume::KvOp::Put(&pool_hk1, &pool_val),
                volume::KvOp::Put(&pool_hgk1, &bkeys::HistoryChangeKind::Put.encode()),
                volume::KvOp::Put(&pool_hk2, &pool_val),
                volume::KvOp::Put(&pool_hgk2, &bkeys::HistoryChangeKind::Put.encode()),
                volume::KvOp::Put(bkeys::HIST_GEN_MARKER, &bkeys::HIST_GEN_MARKER_VALUE),
            ],
            volume::DEFAULT_KV_COMMIT_TIMEOUT,
        )
        .unwrap();
    delete_all_prefix(&shard, bkeys::PIN);

    // Order A: Pool GC runs BEFORE RDB GC on the shared shard.
    // Pool GC must delete ONLY Pool entries and leave the RDB pre-image + index intact so RDB GC
    // can still read the TOAST pointer and build its durable release intent.
    let pool_pruned = branch::prune_unpinned_history(&shard, branch::PruneOwner::Pool).unwrap();
    assert_eq!(pool_pruned, 2);
    assert_eq!(
        f.slab.live_refs(),
        2,
        "Pool GC must not drop RDB pre-images or touch RDB TOAST refs"
    );
    assert!(
        f.count_keys_with_prefix(bkeys::HIST) >= 1,
        "RDB pre-image must survive Pool GC"
    );
    assert!(
        f.count_keys_with_prefix(bkeys::HIST_GEN) >= 1,
        "RDB hist_gen entry must survive Pool GC"
    );

    // Now RDB GC runs: reads the surviving RDB pre-image, commits `[Delete(hk), Delete(hgk), Put(intent)]`,
    // and drains the release intent so the historical TOAST refcount drops cleanly to 0.
    let rdb_pruned =
        rdb::storage::branch_io::prune_unpinned_rdb_history(&shard, f.slab.as_ref()).unwrap();
    assert!(rdb_pruned >= 1);
    assert_eq!(f.count_keys_with_prefix(bkeys::HIST), 0);
    assert_eq!(f.count_keys_with_prefix(bkeys::HIST_GEN), 0);
    assert_eq!(
        f.slab.live_refs(),
        1,
        "RDB GC must release the historical TOAST extent after Pool GC ran first"
    );

    // Order B: RDB GC runs BEFORE Pool GC on the same shared shard.
    let v3 = toast_payload("shared-v3", 8192);
    f.engine
        .execute_statement(
            &main_sess,
            "CREATE DATABASE br_shared2 TEMPLATE postgres",
            &[],
        )
        .await
        .unwrap();
    f.engine
        .execute_statement(
            &main_sess,
            &format!("UPDATE shared_gc SET body = '{v3}' WHERE id = 1"),
            &[],
        )
        .await
        .unwrap();
    assert_eq!(f.slab.live_refs(), 2);
    shard
        .commit_kv_ops(
            &[
                volume::KvOp::Put(&pool_hk1, &pool_val),
                volume::KvOp::Put(&pool_hgk1, &bkeys::HistoryChangeKind::Put.encode()),
            ],
            volume::DEFAULT_KV_COMMIT_TIMEOUT,
        )
        .unwrap();
    delete_all_prefix(&shard, bkeys::PIN);

    let rdb_pruned_2 =
        rdb::storage::branch_io::prune_unpinned_rdb_history(&shard, f.slab.as_ref()).unwrap();
    assert!(rdb_pruned_2 >= 1);
    assert_eq!(f.slab.live_refs(), 1);
    assert_eq!(f.count_keys_with_prefix(bkeys::HIST), 1);
    assert_eq!(f.count_keys_with_prefix(bkeys::HIST_GEN), 1);

    let pool_pruned_2 = branch::prune_unpinned_history(&shard, branch::PruneOwner::Pool).unwrap();
    assert_eq!(pool_pruned_2, 1);
    assert_eq!(f.count_keys_with_prefix(bkeys::HIST), 0);
    assert_eq!(f.count_keys_with_prefix(bkeys::HIST_GEN), 0);

    let _ = f.slab.compact().unwrap();
    let got = f
        .engine
        .execute_statement(&main_sess, "SELECT body FROM shared_gc WHERE id = 1", &[])
        .await
        .unwrap();
    assert_eq!(got.rows[0].values[0], RdbValue::Text(v3));
}

// Include persisted vector records, secondary indexes, branch state, pins and
// both history keys. Compare values as well as key counts on every shard.
fn shard_images(f: &MultiShardFixture) -> Vec<BTreeMap<Vec<u8>, Vec<u8>>> {
    f.stores
        .iter()
        .map(|store| {
            let snap = store.snapshot().unwrap();
            let mut image = BTreeMap::new();
            snap.scan_prefix_iter(b"", volume::tree::MAX_SCAN)
                .visit(|key, value| {
                    image.insert(key.to_vec(), value.to_vec());
                    Ok(())
                })
                .unwrap();
            image
        })
        .collect()
}

#[tokio::test]
async fn truncate_rejects_legacy_second_page_before_any_index_or_row_edit() {
    use contracts::rdb::RdbColumnType as Ty;
    let f = MultiShardFixture::new();
    let session = MultiShardFixture::session("postgres");
    let n = volume::tree::MAX_SCAN + 1;
    let rows = (1..=n)
        .map(|i| format!("({i}, 'inline', '[{i}.0,1.0,0.0]')"))
        .collect::<Vec<_>>()
        .join(",");
    for sql in [
        "CREATE EXTENSION vector",
        "CREATE TABLE docs (id INT PRIMARY KEY, body TEXT, emb VECTOR(3))",
        &format!("INSERT INTO docs VALUES {rows}"),
        "CREATE INDEX docs_id_idx ON docs (id)",
        "CREATE INDEX docs_vec ON docs USING hnsw (emb vector_l2_ops)",
    ] {
        f.engine
            .execute_statement(&session, sql, &[])
            .await
            .unwrap();
    }
    let before = shard_images(&f);
    let (shard, rows) = before
        .iter()
        .enumerate()
        .find(|(_, image)| image.keys().any(|k| k.starts_with(b"\x83rdb/r")))
        .unwrap();
    let keys = rows
        .keys()
        .filter(|k| k.starts_with(b"\x83rdb/r"))
        .collect::<Vec<_>>();
    assert_eq!(keys.len(), n);
    assert_eq!(f.count_keys_with_prefix(b"\x83rdb/i"), n);
    let last = keys[n - 1];
    let legacy = rdb::storage::tuple::encode_tuple(
        1,
        &[Ty::Int4, Ty::Text, Ty::Vector(Some(3))],
        &[
            RdbValue::Int4(n as i32),
            RdbValue::Text(toast_payload("legacy", 8192)),
            RdbValue::Vector(vec![n as f32, 1., 0.]),
        ],
        f.slab.as_ref(),
    )
    .unwrap();
    let replace = |bytes: &[u8]| {
        f.stores[shard]
            .commit_kv_ops(
                &[volume::KvOp::Put(last, bytes)],
                volume::DEFAULT_KV_COMMIT_TIMEOUT,
            )
            .unwrap()
    };
    replace(&legacy.bytes);
    let image = shard_images(&f);
    let refs = f.slab.live_refs();
    let offsets = f.slab.live_offsets();
    let err = f
        .engine
        .execute_statement(&session, "TRUNCATE TABLE docs", &[])
        .await
        .unwrap_err();
    assert!(format!("{err:?}").contains("legacy TOAST"));
    assert_eq!(shard_images(&f), image);
    assert_eq!(f.slab.live_refs(), refs);
    assert_eq!(f.slab.live_offsets(), offsets);
    replace(&rows[last]);
    f.slab.release_batch(&legacy.allocated_toast_ptrs).unwrap();
    f.engine
        .execute_statement(&session, "DROP TABLE docs", &[])
        .await
        .unwrap();
    assert_eq!(f.slab.live_refs(), 0);
    assert_eq!(f.count_keys_with_prefix(b"\x83rdb/r"), 0);
    assert_eq!(f.count_keys_with_prefix(b"\x83rdb/i"), 0);
}

#[tokio::test]
async fn last_pin_conflict_preserves_history_and_branch_across_all_shards() {
    let f = MultiShardFixture::new();
    let session = MultiShardFixture::session("postgres");
    for sql in [
        "CREATE TABLE docs (id INT PRIMARY KEY, body TEXT)",
        "INSERT INTO docs VALUES (1,'old')",
        "CREATE INDEX docs_id_idx ON docs (id)",
    ] {
        f.engine
            .execute_statement(&session, sql, &[])
            .await
            .unwrap();
    }
    let seq = f.engine.pin_time_travel("first").unwrap();
    f.engine
        .execute_statement(&session, "CREATE DATABASE dev TEMPLATE postgres", &[])
        .await
        .unwrap();
    f.engine
        .execute_statement(&session, "UPDATE docs SET body='new' WHERE id=1", &[])
        .await
        .unwrap();
    let store = find_store_with_rdb_history(&f);
    let history = || {
        store
            .snapshot()
            .unwrap()
            .scan_prefix(bkeys::HIST, None, volume::tree::MAX_SCAN)
            .unwrap()
            .entries
            .iter()
            .find(|(k, _)| {
                rdb::storage::keys::is_rdb_row_key(&bkeys::decode_branch_hist_key(k).unwrap().0)
            })
            .cloned()
            .unwrap()
    };
    let (key, original) = history();
    let legacy = rdb::storage::tuple::encode_tuple(
        1,
        &[
            contracts::rdb::RdbColumnType::Int4,
            contracts::rdb::RdbColumnType::Text,
        ],
        &[
            RdbValue::Int4(1),
            RdbValue::Text(toast_payload("legacy", 8192)),
        ],
        f.slab.as_ref(),
    )
    .unwrap();
    let replace = |key: &[u8], value: &[u8]| {
        store
            .commit_kv_ops(
                &[volume::KvOp::Put(key, value)],
                volume::DEFAULT_KV_COMMIT_TIMEOUT,
            )
            .unwrap()
    };
    // A branch purge checks both overlay spaces before marking the
    // branch deleted, even when the main history is still protected.
    let branch = contracts::branch::BranchId::parse("rdb/dev").unwrap();
    let row_key = bkeys::decode_branch_hist_key(&key).unwrap().0;
    for overlay in [
        bkeys::branch_overlay_key(&branch, &row_key).unwrap(),
        bkeys::branch_ohist_key(&branch, &row_key, 1).unwrap(),
    ] {
        assert!(store.snapshot().unwrap().get(&overlay).unwrap().is_none());
        replace(&overlay, &bkeys::encode_live_value(&legacy.bytes).unwrap());
        let image = shard_images(&f);
        let err = f
            .engine
            .execute_statement(&session, "DROP DATABASE dev", &[])
            .await
            .unwrap_err();
        assert!(format!("{err:?}").contains("legacy TOAST"));
        assert_eq!(shard_images(&f), image);
        assert_eq!(f.slab.live_refs(), 1);
        store
            .commit_kv_ops(
                &[volume::KvOp::Delete(&overlay)],
                volume::DEFAULT_KV_COMMIT_TIMEOUT,
            )
            .unwrap();
    }
    replace(&key, &bkeys::encode_live_value(&legacy.bytes).unwrap());
    // A second pin at the same generation still protects this row.
    f.engine.unpin_time_travel("first", seq).unwrap();
    let image = shard_images(&f);
    let err = f
        .engine
        .execute_statement(&session, "DROP DATABASE dev", &[])
        .await
        .unwrap_err();
    assert!(format!("{err:?}").contains("legacy TOAST"));
    assert_eq!(shard_images(&f), image);
    assert_eq!(f.slab.live_refs(), 1);
    // Restore the fixture's original frame, then test an explicit last pin.
    replace(&key, &original);
    let seq = f.engine.pin_time_travel("last").unwrap();
    f.engine
        .execute_statement(&session, "DROP DATABASE dev", &[])
        .await
        .unwrap();
    f.engine
        .execute_statement(&session, "UPDATE docs SET body='newer' WHERE id=1", &[])
        .await
        .unwrap();
    let (key, original) = history();
    replace(&key, &bkeys::encode_live_value(&legacy.bytes).unwrap());
    let image = shard_images(&f);
    assert_eq!(f.count_keys_with_prefix(bkeys::PIN), 4);
    let err = f.engine.unpin_time_travel("last", seq).unwrap_err();
    assert!(format!("{err:?}").contains("legacy TOAST"));
    assert_eq!(shard_images(&f), image);
    assert_eq!(f.slab.live_refs(), 1);
    replace(&key, &original);
    f.slab.release_batch(&legacy.allocated_toast_ptrs).unwrap();
    f.engine.unpin_time_travel("last", seq).unwrap();
    for prefix in [bkeys::PIN, bkeys::HIST, bkeys::HIST_GEN] {
        assert_eq!(f.count_keys_with_prefix(prefix), 0);
    }
    assert_eq!(f.slab.live_refs(), 0);
}

#[tokio::test]
async fn truncate_persists_toast_intent_before_drain() {
    assert!(
        !include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/src/exec/ddl/reclaim.rs"
        ))
        .contains(".release_batch(")
    );
    let f = MultiShardFixture::new();
    let session = MultiShardFixture::session("postgres");
    let payload = toast_payload("truncate", 8192);
    for sql in [
        "CREATE TABLE docs (id INT PRIMARY KEY, body TEXT NOT NULL)",
        &format!("INSERT INTO docs (id,body) VALUES (1,'{payload}')"),
    ] {
        f.engine
            .execute_statement(&session, sql, &[])
            .await
            .unwrap();
    }
    assert_eq!(f.slab.live_refs(), 1);
    f.slab
        .fail_idempotent
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(
        f.engine
            .execute_statement(&session, "TRUNCATE TABLE docs", &[])
            .await
            .is_err()
    );
    let prefix = contracts::slab::release_intent::RELEASE_INTENT_PREFIX;
    assert_eq!(f.count_keys_with_prefix(prefix), 1);
    assert_eq!(f.slab.live_refs(), 1);
    f.slab
        .fail_idempotent
        .store(false, std::sync::atomic::Ordering::SeqCst);
    for store in f.router.all_stores() {
        volume::drain_slab_release_intents(&store, f.slab.as_ref()).unwrap();
        assert_eq!(
            volume::drain_slab_release_intents(&store, f.slab.as_ref()).unwrap(),
            0
        );
    }
    assert_eq!(f.slab.live_refs(), 0);
    assert_eq!(f.count_keys_with_prefix(prefix), 0);
}
