//! Concurrency & consistency regression tests for issue #523:
//! enforcing unique B-tree indexes atomically under concurrent `READ COMMITTED` DML
//! (`INSERT`, `UPDATE`, `DELETE`+`INSERT` reuse, `NULL` semantics, `ROLLBACK`, `SAVEPOINT`,
//! mid-statement error recovery, multi-index canonical-order deadlock freedom, COW branch
//! isolation, and restart parity across a `K = 4` multi-shard cluster).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use bytes::Bytes;
use contracts::{
    rdb::{RdbErrorCode, RdbIsolationLevel, RdbPort, RdbSessionContext, RdbValue},
    slab::{Codec, CompactReport, ContentId, ExtentPtr, SlabId, SlabPort},
    table::{
        EnsurePlatformTablesReply, EnsurePlatformTablesRequest, EnsuredPlatformTable,
        PlatformTableClient, PlatformTableEnsurePort, TableId, TableName, TablePort,
    },
};
use model::{Error, Result, cdc::Sketch};
use parking_lot::{Condvar, Mutex};
use rdb::{RdbConfig, RdbEngine, RdbStoreRouter, shard_key_for_database};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};
use table::engine::TableEngine;
use tokio::sync::Barrier;
use volume::{Limits, Store, device::Group};

const SHARD_COUNT: usize = 4;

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

const SCAN_PAUSE_TIMEOUT: Duration = Duration::from_secs(5);

/// Bounded one-shot scan-pause gate with RAII release so test failures or panics never hang
/// a runtime worker thread.
struct ScanPauseGate {
    state: Mutex<(bool, bool)>,
    cvar: Condvar,
}

impl ScanPauseGate {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new((false, false)),
            cvar: Condvar::new(),
        })
    }

    fn pause_scan(&self) {
        let mut st = self.state.lock();
        st.0 = true;
        self.cvar.notify_all();
        let deadline = Instant::now() + SCAN_PAUSE_TIMEOUT;
        while !st.1 {
            if self.cvar.wait_until(&mut st, deadline).timed_out() {
                assert!(
                    st.1,
                    "timed out waiting for peer to release paused scan after {SCAN_PAUSE_TIMEOUT:?}"
                );
            }
        }
    }

    fn wait_entered_guarded(self: &Arc<Self>) -> ScanReleaseGuard {
        let guard = ScanReleaseGuard(Arc::clone(self));
        let mut st = self.state.lock();
        let deadline = Instant::now() + SCAN_PAUSE_TIMEOUT;
        while !st.0 {
            if self.cvar.wait_until(&mut st, deadline).timed_out() {
                assert!(
                    st.0,
                    "timed out waiting for DML scan to hit TOAST hook after {SCAN_PAUSE_TIMEOUT:?}"
                );
            }
        }
        guard
    }

    fn release(&self) {
        let mut st = self.state.lock();
        st.1 = true;
        self.cvar.notify_all();
    }
}

struct ScanReleaseGuard(Arc<ScanPauseGate>);

impl Drop for ScanReleaseGuard {
    fn drop(&mut self) {
        self.0.release();
    }
}

#[derive(Default)]
struct InMemSlab {
    live: Mutex<BTreeMap<u32, (Bytes, usize)>>,
    next_off: Mutex<u32>,
    /// Optional one-shot bounded pause gate triggered on the next `SlabPort::get` call to
    /// deterministically force a peer commit between scan and reservation.
    pause_next_get: Mutex<Option<Arc<ScanPauseGate>>>,
}

impl InMemSlab {
    fn arm_pause_next_get(&self, gate: Arc<ScanPauseGate>) {
        *self.pause_next_get.lock() = Some(gate);
    }
}

impl SlabPort for InMemSlab {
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
        let bytes = self
            .live
            .lock()
            .get(&ptr.byte_offset)
            .map(|(b, _)| b.clone())
            .ok_or(Error::NotFound)?;
        let gate = self.pause_next_get.lock().take();
        if let Some(gate) = gate {
            gate.pause_scan();
        }
        Ok(bytes)
    }

    fn get_batch(&self, ptrs: &[ExtentPtr]) -> Result<Vec<Bytes>> {
        ptrs.iter().map(|p| self.get(p)).collect()
    }

    fn release(&self, ptr: &ExtentPtr) -> Result<()> {
        let mut live = self.live.lock();
        if let Some((_, refs)) = live.get_mut(&ptr.byte_offset) {
            *refs = refs.saturating_sub(1);
            if *refs == 0 {
                live.remove(&ptr.byte_offset);
            }
        }
        Ok(())
    }

    fn release_batch(&self, ptrs: &[ExtentPtr]) -> Result<()> {
        for p in ptrs {
            self.release(p)?;
        }
        Ok(())
    }

    fn compact(&self) -> Result<CompactReport> {
        Ok(CompactReport::default())
    }
}

struct K4Router {
    shards: Vec<Arc<Store>>,
}

impl K4Router {
    fn open(dir: &Path, create: bool) -> Self {
        let mut shards = Vec::with_capacity(SHARD_COUNT);
        for i in 0..SHARD_COUNT {
            let path = dir.join(format!("shard-{i}.img"));
            let dev = if create {
                Group::create_image(&path, 16 << 20).unwrap()
            } else {
                Group::open(std::slice::from_ref(&path)).unwrap()
            };
            let store = Arc::new(Store::new(dev, Limits::default()).unwrap());
            shards.push(store);
        }
        Self { shards }
    }
}

impl RdbStoreRouter for K4Router {
    fn store_for_shard(&self, shard_key: &[u8]) -> Result<Arc<Store>> {
        let h = blake3::hash(shard_key);
        let idx = (h.as_bytes()[0] as usize) % self.shards.len();
        Ok(Arc::clone(&self.shards[idx]))
    }

    fn all_stores(&self) -> Vec<Arc<Store>> {
        self.shards.clone()
    }
}

fn open_k4_engine(
    dir: &Path,
    create: bool,
    slab: Arc<InMemSlab>,
    cat_slab: Arc<InMemSlab>,
) -> Arc<RdbEngine> {
    let router = Arc::new(K4Router::open(dir, create));
    let cat_path = dir.join("catalog.img");
    let cat_dev = if create {
        Group::create_image(&cat_path, 16 << 20).unwrap()
    } else {
        Group::open(&[cat_path]).unwrap()
    };
    let cat_store = Arc::new(Store::new(cat_dev, Limits::default()).unwrap());
    let table_engine = Arc::new(TableEngine::new(
        cat_store,
        cat_slab as Arc<dyn SlabPort>,
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    ));
    let ensure: Arc<dyn PlatformTableEnsurePort> = Arc::new(LocalEnsure(Arc::clone(&table_engine)));
    let pt_client = PlatformTableClient::new(table_engine as Arc<dyn TablePort>, ensure);
    let _ = shard_key_for_database(1);
    RdbEngine::open(
        router,
        slab,
        pt_client,
        None,
        RdbConfig::default(),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    )
}

fn default_session() -> RdbSessionContext {
    RdbSessionContext::default()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_read_committed_inserts_enforce_unique_btree_index_with_barrier() {
    let dir = tempfile::tempdir().unwrap();
    let slab = Arc::new(InMemSlab::default());
    let cat_slab = Arc::new(InMemSlab::default());
    let engine = open_k4_engine(dir.path(), true, Arc::clone(&slab), Arc::clone(&cat_slab));
    let base = default_session();

    engine
        .execute_statement(
            &base,
            "CREATE TABLE users (id INT PRIMARY KEY, email TEXT UNIQUE, note TEXT)",
            &[],
        )
        .await
        .unwrap();

    // Two concurrent default READ COMMITTED transactions race to insert different PKs
    // with the exact same non-null unique email value.
    let start_barrier = Arc::new(Barrier::new(2));
    let commit_barrier = Arc::new(Barrier::new(2));

    let mut handles = Vec::new();
    for pk in [1i64, 2i64] {
        let eng = Arc::clone(&engine);
        let b_start = Arc::clone(&start_barrier);
        let b_commit = Arc::clone(&commit_barrier);
        let sess_base = base.clone();
        handles.push(tokio::spawn(async move {
            let tx = eng
                .begin_tx(&sess_base, RdbIsolationLevel::ReadCommitted, false)
                .await
                .unwrap();
            let mut s = sess_base;
            s.tx_id = Some(tx.tx_id);

            b_start.wait().await;
            let ins_res = eng
                .execute_statement(
                    &s,
                    &format!("INSERT INTO users (id, email, note) VALUES ({pk}, 'dup@example.com', 'row-{pk}')"),
                    &[],
                )
                .await;
            b_commit.wait().await;

            match ins_res {
                Ok(_) => {
                    eng.commit_tx(&s, tx.tx_id).await.map(|()| pk)
                }
                Err(err) => {
                    eng.rollback_tx(&s, tx.tx_id).await.unwrap();
                    Err(err)
                }
            }
        }));
    }

    let mut winners = Vec::new();
    let mut unique_violations = 0usize;
    for h in handles {
        match h.await.unwrap() {
            Ok(pk) => winners.push(pk),
            Err(err) => {
                assert_eq!(
                    err.code,
                    RdbErrorCode::UniqueViolation,
                    "expected SQLSTATE 23505 unique_violation, got: {err:?}"
                );
                unique_violations += 1;
            }
        }
    }

    assert_eq!(winners.len(), 1, "exactly one concurrent insert must win");
    assert_eq!(
        unique_violations, 1,
        "exactly one concurrent insert must fail with unique_violation"
    );
    let winning_pk = winners[0];

    // Table scan and unique index lookup must strictly agree.
    let full_scan = engine
        .execute_statement(&base, "SELECT id, email FROM users ORDER BY id", &[])
        .await
        .unwrap();
    assert_eq!(full_scan.rows.len(), 1);
    assert_eq!(
        full_scan.rows[0].values,
        vec![
            RdbValue::Int4(winning_pk as i32),
            RdbValue::Text("dup@example.com".into()),
        ]
    );

    let idx_lookup = engine
        .execute_statement(
            &base,
            "SELECT id, email FROM users WHERE email = 'dup@example.com'",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(idx_lookup.rows, full_scan.rows);

    let explain = engine
        .execute_statement(
            &base,
            "EXPLAIN SELECT id, email FROM users WHERE email = 'dup@example.com'",
            &[],
        )
        .await
        .unwrap();
    let plan_text = explain.rows[0].values[0].to_pg_text().unwrap();
    assert!(
        plan_text.contains("BTreeIndexPoint") && plan_text.contains("unique=true"),
        "expected unique B-tree index point plan, got: {plan_text}"
    );

    // Zero leaked reservations or active transactions.
    assert_eq!(engine.tx_manager().active_unique_reservation_count(), 0);
    assert_eq!(engine.tx_manager().active_tx_count(), 0);

    // Restart survival: reopen the K=4 cluster and verify table/index parity persists.
    drop(engine);
    let reopened = open_k4_engine(dir.path(), false, Arc::clone(&slab), Arc::clone(&cat_slab));
    let full_after = reopened
        .execute_statement(&base, "SELECT id, email FROM users ORDER BY id", &[])
        .await
        .unwrap();
    let idx_after = reopened
        .execute_statement(
            &base,
            "SELECT id, email FROM users WHERE email = 'dup@example.com'",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(full_after.rows.len(), 1);
    assert_eq!(idx_after.rows, full_after.rows);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_read_committed_updates_enforce_unique_index_and_same_row_ordering() {
    let dir = tempfile::tempdir().unwrap();
    let slab = Arc::new(InMemSlab::default());
    let cat_slab = Arc::new(InMemSlab::default());
    let engine = open_k4_engine(dir.path(), true, Arc::clone(&slab), Arc::clone(&cat_slab));
    let base = default_session();

    engine
        .execute_statement(
            &base,
            "CREATE TABLE accounts (id INT PRIMARY KEY, handle TEXT UNIQUE, bio TEXT)",
            &[],
        )
        .await
        .unwrap();
    engine
        .execute_statement(
            &base,
            "INSERT INTO accounts VALUES (1, 'alice', 'v1'), (2, 'bob', 'v2')",
            &[],
        )
        .await
        .unwrap();

    // Two concurrent READ COMMITTED updates try to move different rows to the same unique handle.
    let start_barrier = Arc::new(Barrier::new(2));
    let commit_barrier = Arc::new(Barrier::new(2));
    let mut handles = Vec::new();
    for pk in [1i32, 2i32] {
        let eng = Arc::clone(&engine);
        let b_start = Arc::clone(&start_barrier);
        let b_commit = Arc::clone(&commit_barrier);
        let sess_base = base.clone();
        handles.push(tokio::spawn(async move {
            let tx = eng
                .begin_tx(&sess_base, RdbIsolationLevel::ReadCommitted, false)
                .await
                .unwrap();
            let mut s = sess_base;
            s.tx_id = Some(tx.tx_id);

            b_start.wait().await;
            let upd_res = eng
                .execute_statement(
                    &s,
                    &format!("UPDATE accounts SET handle = 'shared' WHERE id = {pk}"),
                    &[],
                )
                .await;
            b_commit.wait().await;

            match upd_res {
                Ok(_) => eng.commit_tx(&s, tx.tx_id).await.map(|()| pk),
                Err(err) => {
                    eng.rollback_tx(&s, tx.tx_id).await.unwrap();
                    Err(err)
                }
            }
        }));
    }

    let mut winners = Vec::new();
    let mut violations = 0usize;
    for h in handles {
        match h.await.unwrap() {
            Ok(pk) => winners.push(pk),
            Err(err) => {
                assert_eq!(err.code, RdbErrorCode::UniqueViolation);
                violations += 1;
            }
        }
    }
    assert_eq!(winners.len(), 1);
    assert_eq!(violations, 1);

    let full = engine
        .execute_statement(&base, "SELECT id, handle FROM accounts ORDER BY id", &[])
        .await
        .unwrap();
    assert_eq!(full.rows.len(), 2);
    let shared_rows: Vec<_> = full
        .rows
        .iter()
        .filter(|r| r.values[1] == RdbValue::Text("shared".into()))
        .collect();
    assert_eq!(shared_rows.len(), 1);
    assert_eq!(shared_rows[0].values[0], RdbValue::Int4(winners[0]));

    let idx = engine
        .execute_statement(
            &base,
            "SELECT id, handle FROM accounts WHERE handle = 'shared'",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(idx.rows.len(), 1);
    assert_eq!(idx.rows[0].values[0], RdbValue::Int4(winners[0]));

    // Same-row READ COMMITTED ordering: a full-row non-indexed UPDATE must serialize with a
    // concurrent UPDATE that changes the same row's unique column so the row cannot revert to
    // the old unique value while the index stays at the new value.
    let before = engine
        .execute_statement(&base, "SELECT handle FROM accounts WHERE id = 1", &[])
        .await
        .unwrap();
    let initial_handle = before.rows[0].values[0].to_pg_text().unwrap();

    let same_row_start = Arc::new(Barrier::new(2));
    let same_row_commit = Arc::new(Barrier::new(2));
    let mut same_row_handles = Vec::new();
    for (tag, sql) in [
        (
            "non_indexed",
            "UPDATE accounts SET bio = 'updated-bio' WHERE id = 1",
        ),
        (
            "unique_col",
            "UPDATE accounts SET handle = 'renamed-row-1' WHERE id = 1",
        ),
    ] {
        let eng = Arc::clone(&engine);
        let b_start = Arc::clone(&same_row_start);
        let b_commit = Arc::clone(&same_row_commit);
        let sess_base = base.clone();
        same_row_handles.push(tokio::spawn(async move {
            let tx = eng
                .begin_tx(&sess_base, RdbIsolationLevel::ReadCommitted, false)
                .await
                .unwrap();
            let mut s = sess_base;
            s.tx_id = Some(tx.tx_id);

            b_start.wait().await;
            let res = eng.execute_statement(&s, sql, &[]).await;
            b_commit.wait().await;

            match res {
                Ok(_) => eng.commit_tx(&s, tx.tx_id).await.map(|()| tag),
                Err(err) => {
                    eng.rollback_tx(&s, tx.tx_id).await.unwrap();
                    Err(err)
                }
            }
        }));
    }

    let mut same_row_winners = Vec::new();
    let mut same_row_conflicts = 0usize;
    for h in same_row_handles {
        match h.await.unwrap() {
            Ok(tag) => same_row_winners.push(tag),
            Err(err) => {
                assert_eq!(
                    err.code,
                    RdbErrorCode::SerializationFailure,
                    "expected SQLSTATE 40001 on concurrent same-row UPDATE, got: {err:?}"
                );
                same_row_conflicts += 1;
            }
        }
    }
    assert_eq!(same_row_winners.len(), 1);
    assert_eq!(same_row_conflicts, 1);

    let row1_full = engine
        .execute_statement(
            &base,
            "SELECT id, handle, bio FROM accounts WHERE id = 1",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(row1_full.rows.len(), 1);
    let final_handle = row1_full.rows[0].values[1].to_pg_text().unwrap();
    let expected_handle = if same_row_winners[0] == "unique_col" {
        "renamed-row-1".to_owned()
    } else {
        initial_handle.clone()
    };
    assert_eq!(final_handle, expected_handle);

    let row1_by_idx = engine
        .execute_statement(
            &base,
            &format!("SELECT id, handle, bio FROM accounts WHERE handle = '{final_handle}'"),
            &[],
        )
        .await
        .unwrap();
    assert_eq!(row1_by_idx.rows, row1_full.rows);

    let stale_handle = if final_handle == "renamed-row-1" {
        initial_handle
    } else {
        "renamed-row-1".to_owned()
    };
    let stale_idx = engine
        .execute_statement(
            &base,
            &format!("SELECT id FROM accounts WHERE handle = '{stale_handle}'"),
            &[],
        )
        .await
        .unwrap();
    assert!(stale_idx.rows.is_empty());

    assert_eq!(engine.tx_manager().active_unique_reservation_count(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stale_update_and_delete_scans_revalidate_after_reserving_row() {
    let dir = tempfile::tempdir().unwrap();
    let slab = Arc::new(InMemSlab::default());
    let cat_slab = Arc::new(InMemSlab::default());
    let engine = open_k4_engine(dir.path(), true, Arc::clone(&slab), Arc::clone(&cat_slab));
    let base = default_session();

    engine
        .execute_statement(
            &base,
            "CREATE TABLE docs (id INT PRIMARY KEY, slug TEXT UNIQUE, note TEXT, payload TEXT)",
            &[],
        )
        .await
        .unwrap();

    // Large payload (> 4 KiB) is stored in TOAST so `decode_tuple` during the DML scan invokes
    // `SlabPort::get`, letting us deterministically commit a peer UPDATE between scan & reservation.
    let toast_payload = "x".repeat(6144);
    engine
        .execute_statement(
            &base,
            "INSERT INTO docs VALUES (1, 'old-del', 'n1', $1), (2, 'old-upd', 'n2', $1)",
            &[RdbValue::Text(toast_payload)],
        )
        .await
        .unwrap();

    // 1. Stale DELETE scan: peer updates row 1's unique slug and commits between DELETE's scan
    //    and row reservation. DELETE must fail closed (40001) and leave the peer's row & index intact.
    let del_gate = ScanPauseGate::new();
    slab.arm_pause_next_get(Arc::clone(&del_gate));

    let eng_del = Arc::clone(&engine);
    let sess_del = base.clone();
    let del_task = tokio::spawn(async move {
        eng_del
            .execute_statement(&sess_del, "DELETE FROM docs WHERE id = 1", &[])
            .await
    });

    // Wait until DELETE has scanned the stale row bytes, then commit a peer unique-key UPDATE.
    // The RAII guard ensures `del_task` is always released even if the peer UPDATE fails/panics.
    {
        let _release_guard = del_gate.wait_entered_guarded();
        engine
            .execute_statement(&base, "UPDATE docs SET slug = 'new-del' WHERE id = 1", &[])
            .await
            .unwrap();
    }

    let del_err = del_task.await.unwrap().unwrap_err();
    assert_eq!(
        del_err.code,
        RdbErrorCode::SerializationFailure,
        "stale DELETE must fail closed with 40001, got: {del_err:?}"
    );

    // Row 1 and its new unique index entry must remain intact, and the old slug must be reusable.
    let row1_full = engine
        .execute_statement(&base, "SELECT id, slug FROM docs WHERE id = 1", &[])
        .await
        .unwrap();
    assert_eq!(row1_full.rows.len(), 1);
    assert_eq!(
        row1_full.rows[0].values[1],
        RdbValue::Text("new-del".into())
    );
    let row1_idx = engine
        .execute_statement(
            &base,
            "SELECT id, slug FROM docs WHERE slug = 'new-del'",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(row1_idx.rows, row1_full.rows);
    engine
        .execute_statement(
            &base,
            "INSERT INTO docs VALUES (101, 'old-del', 'reused', 'small')",
            &[],
        )
        .await
        .unwrap();

    // 2. Stale UPDATE scan: peer updates row 2's unique slug and commits between UPDATE's scan
    //    and row reservation. UPDATE must fail closed (40001) without overwriting the new slug.
    let upd_gate = ScanPauseGate::new();
    slab.arm_pause_next_get(Arc::clone(&upd_gate));

    let eng_upd = Arc::clone(&engine);
    let sess_upd = base.clone();
    let upd_task = tokio::spawn(async move {
        eng_upd
            .execute_statement(
                &sess_upd,
                "UPDATE docs SET note = 'stale-write' WHERE id = 2",
                &[],
            )
            .await
    });

    {
        let _release_guard = upd_gate.wait_entered_guarded();
        engine
            .execute_statement(&base, "UPDATE docs SET slug = 'new-upd' WHERE id = 2", &[])
            .await
            .unwrap();
    }

    let upd_err = upd_task.await.unwrap().unwrap_err();
    assert_eq!(
        upd_err.code,
        RdbErrorCode::SerializationFailure,
        "stale UPDATE must fail closed with 40001, got: {upd_err:?}"
    );

    let row2_full = engine
        .execute_statement(&base, "SELECT id, slug, note FROM docs WHERE id = 2", &[])
        .await
        .unwrap();
    assert_eq!(row2_full.rows.len(), 1);
    assert_eq!(
        row2_full.rows[0].values,
        vec![
            RdbValue::Int4(2),
            RdbValue::Text("new-upd".into()),
            RdbValue::Text("n2".into()),
        ]
    );
    let row2_idx = engine
        .execute_statement(
            &base,
            "SELECT id, slug, note FROM docs WHERE slug = 'new-upd'",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(row2_idx.rows, row2_full.rows);
    let old_upd_idx = engine
        .execute_statement(&base, "SELECT id FROM docs WHERE slug = 'old-upd'", &[])
        .await
        .unwrap();
    assert!(old_upd_idx.rows.is_empty());

    assert_eq!(engine.tx_manager().active_unique_reservation_count(), 0);
    assert_eq!(engine.tx_manager().active_tx_count(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nulls_rollback_savepoint_and_statement_error_preserve_unique_semantics() {
    let dir = tempfile::tempdir().unwrap();
    let slab = Arc::new(InMemSlab::default());
    let cat_slab = Arc::new(InMemSlab::default());
    let engine = open_k4_engine(dir.path(), true, Arc::clone(&slab), Arc::clone(&cat_slab));
    let base = default_session();

    engine
        .execute_statement(
            &base,
            "CREATE TABLE items (id INT PRIMARY KEY, sku TEXT UNIQUE)",
            &[],
        )
        .await
        .unwrap();

    // 1. Multiple NULLs succeed concurrently under READ COMMITTED.
    let tx_n1 = engine
        .begin_tx(&base, RdbIsolationLevel::ReadCommitted, false)
        .await
        .unwrap();
    let tx_n2 = engine
        .begin_tx(&base, RdbIsolationLevel::ReadCommitted, false)
        .await
        .unwrap();
    let mut sn1 = base.clone();
    sn1.tx_id = Some(tx_n1.tx_id);
    let mut sn2 = base.clone();
    sn2.tx_id = Some(tx_n2.tx_id);

    engine
        .execute_statement(&sn1, "INSERT INTO items VALUES (1, NULL)", &[])
        .await
        .unwrap();
    engine
        .execute_statement(&sn2, "INSERT INTO items VALUES (2, NULL)", &[])
        .await
        .unwrap();
    engine.commit_tx(&sn1, tx_n1.tx_id).await.unwrap();
    engine.commit_tx(&sn2, tx_n2.tx_id).await.unwrap();
    assert_eq!(engine.tx_manager().active_unique_reservation_count(), 0);

    // 2. ROLLBACK releases the unique reservation so another transaction can insert the value.
    let tx1 = engine
        .begin_tx(&base, RdbIsolationLevel::ReadCommitted, false)
        .await
        .unwrap();
    let mut s1 = base.clone();
    s1.tx_id = Some(tx1.tx_id);
    engine
        .execute_statement(&s1, "INSERT INTO items VALUES (10, 'sku-rollback')", &[])
        .await
        .unwrap();

    let conflict = engine
        .execute_statement(&base, "INSERT INTO items VALUES (11, 'sku-rollback')", &[])
        .await
        .unwrap_err();
    assert_eq!(conflict.code, RdbErrorCode::UniqueViolation);

    engine.rollback_tx(&s1, tx1.tx_id).await.unwrap();
    assert_eq!(engine.tx_manager().active_unique_reservation_count(), 0);

    engine
        .execute_statement(&base, "INSERT INTO items VALUES (11, 'sku-rollback')", &[])
        .await
        .unwrap();
    assert_eq!(engine.tx_manager().active_unique_reservation_count(), 0);

    // 3. ROLLBACK TO SAVEPOINT releases only post-savepoint reservations.
    let tx_sp = engine
        .begin_tx(&base, RdbIsolationLevel::ReadCommitted, false)
        .await
        .unwrap();
    let mut ssp = base.clone();
    ssp.tx_id = Some(tx_sp.tx_id);
    engine
        .execute_statement(&ssp, "INSERT INTO items VALUES (20, 'sku-keep')", &[])
        .await
        .unwrap();
    engine
        .execute_statement(&ssp, "SAVEPOINT sp1", &[])
        .await
        .unwrap();
    engine
        .execute_statement(&ssp, "INSERT INTO items VALUES (21, 'sku-drop')", &[])
        .await
        .unwrap();
    engine
        .execute_statement(&ssp, "ROLLBACK TO SAVEPOINT sp1", &[])
        .await
        .unwrap();

    // 'sku-drop' is immediately free for another tx, while 'sku-keep' remains reserved.
    engine
        .execute_statement(&base, "INSERT INTO items VALUES (22, 'sku-drop')", &[])
        .await
        .unwrap();
    let still_held = engine
        .execute_statement(&base, "INSERT INTO items VALUES (23, 'sku-keep')", &[])
        .await
        .unwrap_err();
    assert_eq!(still_held.code, RdbErrorCode::UniqueViolation);

    // 4. Mid-statement error inside explicit tx releases reservations acquired by the failed stmt.
    let stmt_err = engine
        .execute_statement(
            &ssp,
            "INSERT INTO items VALUES (24, 'sku-partial'), (25, 'sku-keep')",
            &[],
        )
        .await
        .unwrap_err();
    assert_eq!(stmt_err.code, RdbErrorCode::UniqueViolation);

    // 'sku-partial' must have been released by statement checkpoint restore.
    engine
        .execute_statement(&base, "INSERT INTO items VALUES (26, 'sku-partial')", &[])
        .await
        .unwrap();

    engine.commit_tx(&ssp, tx_sp.tx_id).await.unwrap();
    assert_eq!(engine.tx_manager().active_unique_reservation_count(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn delete_insert_reuse_multi_index_no_deadlock_and_cow_branch_isolation() {
    let dir = tempfile::tempdir().unwrap();
    let slab = Arc::new(InMemSlab::default());
    let cat_slab = Arc::new(InMemSlab::default());
    let engine = open_k4_engine(dir.path(), true, Arc::clone(&slab), Arc::clone(&cat_slab));
    let base = default_session();

    engine
        .execute_statement(
            &base,
            "CREATE TABLE pairs (id INT PRIMARY KEY, u1 TEXT UNIQUE, u2 TEXT UNIQUE)",
            &[],
        )
        .await
        .unwrap();

    // 1. Same-tx DELETE + INSERT reuse of a unique key.
    engine
        .execute_statement(&base, "INSERT INTO pairs VALUES (1, 'a1', 'b1')", &[])
        .await
        .unwrap();
    let tx_reuse = engine
        .begin_tx(&base, RdbIsolationLevel::ReadCommitted, false)
        .await
        .unwrap();
    let mut sr = base.clone();
    sr.tx_id = Some(tx_reuse.tx_id);
    engine
        .execute_statement(&sr, "DELETE FROM pairs WHERE id = 1", &[])
        .await
        .unwrap();
    engine
        .execute_statement(&sr, "INSERT INTO pairs VALUES (2, 'a1', 'b1')", &[])
        .await
        .unwrap();
    engine.commit_tx(&sr, tx_reuse.tx_id).await.unwrap();

    let lookup = engine
        .execute_statement(&base, "SELECT id FROM pairs WHERE u1 = 'a1'", &[])
        .await
        .unwrap();
    assert_eq!(lookup.rows.len(), 1);
    assert_eq!(lookup.rows[0].values[0], RdbValue::Int4(2));

    // 2. Cross-tx DELETE + INSERT reuse.
    engine
        .execute_statement(&base, "DELETE FROM pairs WHERE id = 2", &[])
        .await
        .unwrap();
    engine
        .execute_statement(&base, "INSERT INTO pairs VALUES (3, 'a1', 'b1')", &[])
        .await
        .unwrap();
    assert_eq!(engine.tx_manager().active_unique_reservation_count(), 0);

    // 3. Multi-index concurrent race across 8 tasks with overlapping (u1, u2) pairs:
    // canonical-ordered atomic reservation prevents deadlocks and guarantees uniqueness.
    let candidates = [
        (100, "x1", "y1"),
        (101, "x1", "y2"),
        (102, "x2", "y1"),
        (103, "x2", "y2"),
        (104, "x1", "y1"),
        (105, "x2", "y2"),
        (106, "x3", "y1"),
        (107, "x1", "y3"),
    ];
    let barrier = Arc::new(Barrier::new(candidates.len()));
    let mut handles = Vec::new();
    for (pk, u1, u2) in candidates {
        let eng = Arc::clone(&engine);
        let b = Arc::clone(&barrier);
        let s = base.clone();
        handles.push(tokio::spawn(async move {
            b.wait().await;
            eng.execute_statement(
                &s,
                &format!("INSERT INTO pairs VALUES ({pk}, '{u1}', '{u2}')"),
                &[],
            )
            .await
        }));
    }
    for h in handles {
        let res = h.await.unwrap();
        if let Err(err) = res {
            assert_eq!(err.code, RdbErrorCode::UniqueViolation);
        }
    }

    let all_rows = engine
        .execute_statement(&base, "SELECT id, u1, u2 FROM pairs ORDER BY id", &[])
        .await
        .unwrap();
    let mut seen_u1 = BTreeSet::new();
    let mut seen_u2 = BTreeSet::new();
    for row in &all_rows.rows {
        let pk = row.values[0].clone();
        let u1 = row.values[1].to_pg_text().unwrap();
        let u2 = row.values[2].to_pg_text().unwrap();
        assert!(seen_u1.insert(u1.clone()), "duplicate u1 committed: {u1}");
        assert!(seen_u2.insert(u2.clone()), "duplicate u2 committed: {u2}");

        let by_u1 = engine
            .execute_statement(
                &base,
                &format!("SELECT id FROM pairs WHERE u1 = '{u1}'"),
                &[],
            )
            .await
            .unwrap();
        assert_eq!(by_u1.rows.len(), 1);
        assert_eq!(by_u1.rows[0].values[0], pk);

        let by_u2 = engine
            .execute_statement(
                &base,
                &format!("SELECT id FROM pairs WHERE u2 = '{u2}'"),
                &[],
            )
            .await
            .unwrap();
        assert_eq!(by_u2.rows.len(), 1);
        assert_eq!(by_u2.rows[0].values[0], pk);
    }

    // 4. COW branch isolation: uncommitted unique key on main does not block independent branch.
    engine
        .execute_statement(&base, "CREATE DATABASE br1 TEMPLATE postgres", &[])
        .await
        .unwrap();
    let mut br_sess = default_session();
    br_sess.database = "br1".into();

    let tx_main = engine
        .begin_tx(&base, RdbIsolationLevel::ReadCommitted, false)
        .await
        .unwrap();
    let mut s_main = base.clone();
    s_main.tx_id = Some(tx_main.tx_id);
    engine
        .execute_statement(
            &s_main,
            "INSERT INTO pairs VALUES (500, 'branch-u1', 'branch-u2')",
            &[],
        )
        .await
        .unwrap();

    // Branch inserts the exact same unique keys while main's tx is still open.
    engine
        .execute_statement(
            &br_sess,
            "INSERT INTO pairs VALUES (501, 'branch-u1', 'branch-u2')",
            &[],
        )
        .await
        .unwrap();
    engine.commit_tx(&s_main, tx_main.tx_id).await.unwrap();

    let main_row = engine
        .execute_statement(&base, "SELECT id FROM pairs WHERE u1 = 'branch-u1'", &[])
        .await
        .unwrap();
    let br_row = engine
        .execute_statement(&br_sess, "SELECT id FROM pairs WHERE u1 = 'branch-u1'", &[])
        .await
        .unwrap();
    assert_eq!(main_row.rows[0].values[0], RdbValue::Int4(500));
    assert_eq!(br_row.rows[0].values[0], RdbValue::Int4(501));
    assert_eq!(engine.tx_manager().active_unique_reservation_count(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pk_only_table_serializes_in_place_update_with_pk_changing_update() {
    let dir = tempfile::tempdir().unwrap();
    let slab = Arc::new(InMemSlab::default());
    let cat_slab = Arc::new(InMemSlab::default());
    let engine = open_k4_engine(dir.path(), true, Arc::clone(&slab), Arc::clone(&cat_slab));
    let base = default_session();

    // Primary-key-only table (zero secondary unique/non-unique B-tree indexes).
    engine
        .execute_statement(
            &base,
            "CREATE TABLE pk_only (id INT PRIMARY KEY, val TEXT, payload TEXT)",
            &[],
        )
        .await
        .unwrap();
    let toast_payload = "p".repeat(6144);
    engine
        .execute_statement(
            &base,
            "INSERT INTO pk_only VALUES (1, 'v1', 'small'), (10, 'v10', $1), (30, 'v30', $1)",
            &[RdbValue::Text(toast_payload)],
        )
        .await
        .unwrap();

    // 1. Concurrent READ COMMITTED race on row 1: in-place PK-unchanged UPDATE vs PK-changing
    //    UPDATE moving row 1 -> 2. Exactly one must commit; the old key must never be recreated.
    let start_barrier = Arc::new(Barrier::new(2));
    let commit_barrier = Arc::new(Barrier::new(2));
    let mut handles = Vec::new();
    for (tag, sql) in [
        ("in_place", "UPDATE pk_only SET val = 'edited' WHERE id = 1"),
        ("move_pk", "UPDATE pk_only SET id = 2 WHERE id = 1"),
    ] {
        let eng = Arc::clone(&engine);
        let b_start = Arc::clone(&start_barrier);
        let b_commit = Arc::clone(&commit_barrier);
        let sess_base = base.clone();
        handles.push(tokio::spawn(async move {
            let tx = eng
                .begin_tx(&sess_base, RdbIsolationLevel::ReadCommitted, false)
                .await
                .unwrap();
            let mut s = sess_base;
            s.tx_id = Some(tx.tx_id);

            b_start.wait().await;
            let res = eng.execute_statement(&s, sql, &[]).await;
            b_commit.wait().await;

            match res {
                Ok(_) => eng.commit_tx(&s, tx.tx_id).await.map(|()| tag),
                Err(err) => {
                    eng.rollback_tx(&s, tx.tx_id).await.unwrap();
                    Err(err)
                }
            }
        }));
    }

    let mut winners = Vec::new();
    let mut conflicts = 0usize;
    for h in handles {
        match h.await.unwrap() {
            Ok(tag) => winners.push(tag),
            Err(err) => {
                assert_eq!(
                    err.code,
                    RdbErrorCode::SerializationFailure,
                    "expected SQLSTATE 40001 on PK-only same-row PK-move race, got: {err:?}"
                );
                conflicts += 1;
            }
        }
    }
    assert_eq!(winners.len(), 1);
    assert_eq!(conflicts, 1);

    let rows_1_2 = engine
        .execute_statement(
            &base,
            "SELECT id, val FROM pk_only WHERE id <= 2 ORDER BY id",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(
        rows_1_2.rows.len(),
        1,
        "moving row 1 -> 2 must never leave both row 1 and row 2: {:?}",
        rows_1_2.rows
    );
    if winners[0] == "move_pk" {
        assert_eq!(
            rows_1_2.rows[0].values,
            vec![RdbValue::Int4(2), RdbValue::Text("v1".into())]
        );
    } else {
        assert_eq!(
            rows_1_2.rows[0].values,
            vec![RdbValue::Int4(1), RdbValue::Text("edited".into())]
        );
    }

    // 2. Stale in-place UPDATE scan on PK-only table: peer moves row 10 -> 20 and commits
    //    between scan and shared reservation. The stale UPDATE must fail closed (40001) and
    //    never recreate row 10.
    let gate = ScanPauseGate::new();
    slab.arm_pause_next_get(Arc::clone(&gate));

    let eng_stale = Arc::clone(&engine);
    let sess_stale = base.clone();
    let stale_task = tokio::spawn(async move {
        eng_stale
            .execute_statement(
                &sess_stale,
                "UPDATE pk_only SET val = 'resurrected' WHERE id = 10",
                &[],
            )
            .await
    });

    {
        let _release_guard = gate.wait_entered_guarded();
        engine
            .execute_statement(&base, "UPDATE pk_only SET id = 20 WHERE id = 10", &[])
            .await
            .unwrap();
    }

    let stale_err = stale_task.await.unwrap().unwrap_err();
    assert_eq!(
        stale_err.code,
        RdbErrorCode::SerializationFailure,
        "stale PK-only in-place UPDATE must fail closed with 40001, got: {stale_err:?}"
    );

    let rows_10_20 = engine
        .execute_statement(
            &base,
            "SELECT id, val FROM pk_only WHERE id >= 10 AND id <= 20 ORDER BY id",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(rows_10_20.rows.len(), 1);
    assert_eq!(
        rows_10_20.rows[0].values,
        vec![RdbValue::Int4(20), RdbValue::Text("v10".into())]
    );

    // 3. Stale in-place UPDATE scan with PK key reuse: peer moves row 30 -> 31 AND inserts a
    //    replacement row at id = 30 between scan and shared reservation. Revalidating exact row
    //    bytes under the shared reservation must fail closed (40001) and leave the replacement
    //    row at id = 30 intact.
    let reuse_gate = ScanPauseGate::new();
    slab.arm_pause_next_get(Arc::clone(&reuse_gate));

    let eng_reuse = Arc::clone(&engine);
    let sess_reuse = base.clone();
    let reuse_task = tokio::spawn(async move {
        eng_reuse
            .execute_statement(
                &sess_reuse,
                "UPDATE pk_only SET val = 'stale-overwrite' WHERE id = 30",
                &[],
            )
            .await
    });

    {
        let _release_guard = reuse_gate.wait_entered_guarded();
        engine
            .execute_statement(&base, "UPDATE pk_only SET id = 31 WHERE id = 30", &[])
            .await
            .unwrap();
        engine
            .execute_statement(
                &base,
                "INSERT INTO pk_only VALUES (30, 'replacement', 'fresh')",
                &[],
            )
            .await
            .unwrap();
    }

    let reuse_err = reuse_task.await.unwrap().unwrap_err();
    assert_eq!(
        reuse_err.code,
        RdbErrorCode::SerializationFailure,
        "stale PK-only in-place UPDATE after key reuse must fail closed with 40001, got: {reuse_err:?}"
    );

    let rows_30_31 = engine
        .execute_statement(
            &base,
            "SELECT id, val FROM pk_only WHERE id >= 30 ORDER BY id",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(rows_30_31.rows.len(), 2);
    assert_eq!(
        rows_30_31.rows[0].values,
        vec![RdbValue::Int4(30), RdbValue::Text("replacement".into())]
    );
    assert_eq!(
        rows_30_31.rows[1].values,
        vec![RdbValue::Int4(31), RdbValue::Text("v30".into())]
    );

    assert_eq!(engine.tx_manager().active_unique_reservation_count(), 0);
    assert_eq!(engine.tx_manager().active_tx_count(), 0);
}
