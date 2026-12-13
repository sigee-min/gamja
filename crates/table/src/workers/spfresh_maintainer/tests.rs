use super::{
    IndexTarget, SpfreshMaintainer,
    persist::{
        PersistPlan, PersistState, measure_retained_logical_inventory, persist_mutation_batches,
        stage_tx_batch,
    },
};
use crate::{
    engine::{
        KvDurabilityPort, TableEngine, WriteContext, WriteOpKind,
        codec::{VecIndexManifest, stored_raw_or_slab_bytes},
        sparse::tiering::load_cold_sparse_manifest_snap,
        store_io::{self, scan_snapshot_prefix},
        vector_tiering::load_cold_manifest_snap,
    },
    keys,
    test_support::{
        del, full_schema, get, hybrid_schema, make_item, open_store, put, tkey, unit_vec,
    },
};
use contracts::{
    slab::SlabPort,
    table::{
        AttributeValue, BatchWriteOp, BatchWriteReq, BatchWriteTableOps, QuantizationKind, TableId,
        TablePort,
    },
};
use model::Result;
use replication::slab::SlabFabric;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use vector::{
    DistanceMetric, QuantizerKind,
    spfresh::{CentroidDirectory, DirEntry, LireOutcome, PostingList, SpfreshConfig},
};
use volume::{Limits, Snapshot, Store, device::Group};

#[derive(Default)]
struct CommitCounterBridge {
    commits: AtomicUsize,
}

impl CommitCounterBridge {
    fn count(&self) -> usize {
        self.commits.load(Ordering::Relaxed)
    }
}

impl KvDurabilityPort for CommitCounterBridge {
    fn commit_kv_ops(&self, _scope_id: u64, _encoded_ops: &[u8]) -> Result<bool> {
        self.commits.fetch_add(1, Ordering::Relaxed);
        Ok(false)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RetainedLogicalBytes {
    hot_extent_bytes: u64,
    cold_extent_bytes: u64,
    directory_bytes: u64,
    list_keys: usize,
    raw_keys: usize,
    cold_lists: usize,
}

impl RetainedLogicalBytes {
    fn total_bytes(self) -> u64 {
        self.hot_extent_bytes
            .saturating_add(self.cold_extent_bytes)
            .saturating_add(self.directory_bytes)
    }
}

fn measure_retained_logical_bytes(
    snap: &Snapshot,
    slab: &dyn SlabPort,
    table_id: TableId,
    vidx_id: u32,
) -> Result<RetainedLogicalBytes> {
    let mut hot_extent_bytes = 0u64;
    let mut list_keys = 0usize;
    let mut raw_keys = 0usize;

    let list_prefix = keys::vec_list_extent_index_prefix(table_id, vidx_id)?;
    scan_snapshot_prefix(snap, &list_prefix, None, true, |_, v| {
        list_keys += 1;
        hot_extent_bytes = hot_extent_bytes.saturating_add(stored_raw_or_slab_bytes(v)? as u64);
        Ok(true)
    })?;

    let raw_prefix = keys::vec_raw_extent_index_prefix(table_id, vidx_id)?;
    scan_snapshot_prefix(snap, &raw_prefix, None, true, |_, v| {
        raw_keys += 1;
        hot_extent_bytes = hot_extent_bytes.saturating_add(stored_raw_or_slab_bytes(v)? as u64);
        Ok(true)
    })?;

    let cold_manifest = load_cold_manifest_snap(snap, slab, table_id, vidx_id)?;
    let (cold_extent_bytes, cold_lists) = match cold_manifest.as_ref() {
        Some(m) => (m.total_logical_bytes(), m.lists.len()),
        None => (0, 0),
    };

    let dir_key = keys::spfresh_dir_key(table_id, vidx_id)?;
    let directory_bytes = match snap.get(&dir_key)? {
        Some(raw) => stored_raw_or_slab_bytes(&raw)? as u64,
        None => 0,
    };

    let measured = RetainedLogicalBytes {
        hot_extent_bytes,
        cold_extent_bytes,
        directory_bytes,
        list_keys,
        raw_keys,
        cold_lists,
    };
    let prod = measure_retained_logical_inventory(
        snap,
        &IndexTarget {
            table_id,
            vidx_id,
            dim: 0,
        },
        cold_manifest.as_ref(),
    )?;
    assert_eq!(prod.hot_extent_bytes, measured.hot_extent_bytes);
    assert_eq!(prod.cold_extent_bytes, measured.cold_extent_bytes);
    assert_eq!(prod.directory_bytes, measured.directory_bytes);
    assert_eq!(prod.total_bytes(), measured.total_bytes());
    Ok(measured)
}

fn overwrite_manifest_total_bytes(
    engine: &TableEngine,
    table_id: TableId,
    vidx_id: u32,
    total_bytes: u64,
) -> Result<VecIndexManifest> {
    let snap = engine.store.snapshot()?;
    let mut manifest = read_manifest(&snap, table_id, vidx_id)?;
    drop(snap);
    manifest.total_bytes = total_bytes;
    let key = VecIndexManifest::meta_key(table_id, vidx_id)?;
    let ctx = WriteContext {
        table_id,
        kind: WriteOpKind::VectorCompact,
    };
    engine.execute_write_tx(table_id, &ctx, |tx| tx.put(&key, &manifest.encode()))?;
    Ok(manifest)
}

fn read_manifest(snap: &Snapshot, table_id: TableId, vidx_id: u32) -> Result<VecIndexManifest> {
    let key = VecIndexManifest::meta_key(table_id, vidx_id)?;
    let raw = snap
        .get(&key)?
        .expect("VecIndexManifest should be persisted");
    VecIndexManifest::decode(&raw)
}

fn build_posting_list(
    cfg: &SpfreshConfig,
    list_id: u32,
    version: u64,
    record_start: u64,
    count: usize,
) -> Result<PostingList> {
    let centroid = unit_vec(u64::from(list_id) + 100, cfg.dim);
    let mut list = PostingList::new(cfg, list_id, version, centroid);
    for i in 0..count {
        let rec_id = record_start + i as u64;
        list.append_vector(rec_id, version, rec_id, &unit_vec(rec_id + 1_000, cfg.dim))?;
    }
    Ok(list)
}

fn seed_initial_index(
    engine: &TableEngine,
    target: &IndexTarget,
    ctx: &WriteContext,
    cfg: &SpfreshConfig,
    list_specs: &[(u32, usize)],
) -> Result<(VecIndexManifest, u64)> {
    let mut dir = CentroidDirectory::new(cfg.clone())?;
    dir.global_version = 1;
    let mut next_rec = 1u64;
    let mut total_bytes = 0u64;

    for &(list_id, count) in list_specs {
        let list = build_posting_list(cfg, list_id, 1, next_rec, count)?;
        next_rec += count as u64;
        dir.next_list_id = dir.next_list_id.max(list_id + 1);
        dir.entries.push(DirEntry {
            list_id,
            version: 1,
            count: count as u32,
            centroid: list.centroid.clone(),
        });
        let (_, new_b) = engine.execute_write_tx(target.table_id, ctx, |tx| {
            store_io::write_posting_list(tx, target.table_id, target.vidx_id, &list)
        })?;
        total_bytes = total_bytes.saturating_add(new_b);
    }

    let (_, dir_bytes) = engine.execute_write_tx(target.table_id, ctx, |tx| {
        store_io::write_centroid_directory_tx(tx, target.table_id, target.vidx_id, &dir)
    })?;
    total_bytes = total_bytes.saturating_add(dir_bytes);

    let manifest = VecIndexManifest {
        vector_count: next_rec - 1,
        list_count: list_specs.len() as u32,
        total_bytes,
        next_record_id: next_rec,
        next_record_version: 2,
    };
    let manifest_key = VecIndexManifest::meta_key(target.table_id, target.vidx_id)?;
    engine.execute_write_tx(target.table_id, ctx, |tx| {
        tx.put(&manifest_key, &manifest.encode())
    })?;

    Ok((manifest, dir_bytes))
}

#[test]
fn persist_multi_batch_deleted_lists_updates_manifest_and_survives_reopen() -> Result<()> {
    let dir_tmp = tempfile::tempdir()?;
    let img_path = dir_tmp.path().join("spfresh-multi-batch-del.img");
    let store = open_store(&img_path);
    let commits = Arc::new(CommitCounterBridge::default());
    let engine = TableEngine::with_bridge_for_test(Arc::clone(&store), commits.clone());

    let tid = TableId(701);
    let dim = 64usize;
    engine.create_table(&full_schema(
        tid,
        "spfresh-multi-del",
        QuantizationKind::Float32,
        dim as u16,
        4,
    ))?;
    let vidx_id = keys::deterministic_index_id("vec-idx");
    let target = IndexTarget {
        table_id: tid,
        vidx_id,
        dim,
    };
    let ctx = WriteContext {
        table_id: tid,
        kind: WriteOpKind::VectorCompact,
    };
    let cfg = SpfreshConfig::new(dim, DistanceMetric::Cosine, QuantizerKind::Float32);

    // Seed 10 lists including slab-spilled payloads (> 4 KiB) and inline payloads.
    let list_specs = [
        (0, 4),
        (1, 3),
        (2, 24), // slab-spilled posting + raw extents
        (3, 5),
        (4, 20), // slab-spilled
        (5, 6),
        (6, 7),
        (7, 18), // slab-spilled
        (8, 4),
        (9, 5),
    ];
    let (old_manifest, _old_dir_bytes) =
        seed_initial_index(&engine, &target, &ctx, &cfg, &list_specs)?;

    let snap_before = store.snapshot()?;
    let slab = engine.slab_port();
    let retained_before =
        measure_retained_logical_bytes(&snap_before, slab.as_ref(), tid, vidx_id)?;
    let initial_inventory = measure_retained_logical_inventory(&snap_before, &target, None)?;
    assert_eq!(old_manifest.total_bytes, retained_before.total_bytes());
    assert_eq!(retained_before.list_keys, 10);
    assert_eq!(retained_before.raw_keys, 10);
    drop(snap_before);

    // Keep list 0 (updated) and list 1 (untouched); delete lists 2..=9 across multiple batches.
    let updated_list0 = build_posting_list(&cfg, 0, 2, 1, 6)?;
    let mut new_dir = CentroidDirectory::new(cfg.clone())?;
    new_dir.next_list_id = 10;
    new_dir.global_version = 2;
    new_dir.entries = vec![
        DirEntry {
            list_id: 0,
            version: 2,
            count: 6,
            centroid: updated_list0.centroid.clone(),
        },
        DirEntry {
            list_id: 1,
            version: 1,
            count: 3,
            centroid: unit_vec(101, dim),
        },
    ];
    let expected_new_dir_bytes = new_dir.encode()?.len() as u64;

    let outcome = LireOutcome {
        directory: new_dir,
        updated_lists: vec![updated_list0],
        deleted_list_ids: vec![2, 3, 4, 5, 6, 7, 8, 9],
        moved_records: Vec::new(),
        splits: 0,
        merges: 8,
        reassigned_vectors: 0,
    };

    let manifest_key = VecIndexManifest::meta_key(tid, vidx_id)?;
    let commits_before = commits.count();
    let plan = PersistPlan {
        manifest_key: &manifest_key,
        outcome: &outcome,
        kv_ops: &[],
        delta_keys_to_clear: &[],
        vector_count: 9,
        list_count: 2,
        next_record_id: old_manifest.next_record_id,
        max_seen_version: 3,
        max_ops: 10, // Forces multi-batch deletion before the directory tx.
        max_bytes: 256 * 1024,
    };
    let mut state = PersistState::new(None, Vec::new(), initial_inventory);
    persist_mutation_batches(&engine, &target, &ctx, &plan, &mut state)?;
    let tx_commits = commits.count() - commits_before;

    // Verify multiple transactions were required to drain all deleted lists.
    assert!(
        tx_commits >= 3,
        "expected >= 3 transactions for multi-batch deleted-list cleanup, got {tx_commits}"
    );
    assert_eq!(state.del_list_idx, outcome.deleted_list_ids.len());
    assert_eq!(state.inventory.directory_bytes, expected_new_dir_bytes);
    assert_eq!(
        state.inventory.hot_extent_bytes,
        initial_inventory
            .hot_extent_bytes
            .saturating_sub(state.extent_bytes_removed)
            .saturating_add(state.extent_bytes_added)
    );
    assert_eq!(state.inventory.cold_extent_bytes, 0);

    let snap_after = store.snapshot()?;
    let retained_after = measure_retained_logical_bytes(&snap_after, slab.as_ref(), tid, vidx_id)?;
    let manifest_after = read_manifest(&snap_after, tid, vidx_id)?;
    assert_eq!(retained_after.list_keys, 2);
    assert_eq!(retained_after.raw_keys, 2);
    assert_eq!(state.final_total_bytes, retained_after.total_bytes());
    assert_eq!(manifest_after.total_bytes, retained_after.total_bytes());
    assert_eq!(manifest_after.vector_count, 9);
    assert_eq!(manifest_after.list_count, 2);
    drop(snap_after);

    // Reopen Store from disk and confirm manifest & retained logical extent bytes still match.
    drop(engine);
    drop(store);
    let reopened = open_store(&img_path);
    let reopened_engine = TableEngine::new_for_test(Arc::clone(&reopened));
    let snap_reopened = reopened.snapshot()?;
    let retained_reopened = measure_retained_logical_bytes(
        &snap_reopened,
        reopened_engine.slab_port().as_ref(),
        tid,
        vidx_id,
    )?;
    let manifest_reopened = read_manifest(&snap_reopened, tid, vidx_id)?;
    assert_eq!(retained_reopened, retained_after);
    assert_eq!(
        manifest_reopened.total_bytes,
        retained_reopened.total_bytes()
    );
    Ok(())
}

#[test]
fn stage_tx_batch_keeps_manifest_exact_at_every_commit_boundary_including_absent_lists()
-> Result<()> {
    let dir_tmp = tempfile::tempdir()?;
    let img_path = dir_tmp.path().join("spfresh-step-boundary.img");
    let store = open_store(&img_path);
    let engine = TableEngine::new_for_test(Arc::clone(&store));

    let tid = TableId(702);
    let dim = 16usize;
    engine.create_table(&full_schema(
        tid,
        "spfresh-step",
        QuantizationKind::Float32,
        dim as u16,
        4,
    ))?;
    let vidx_id = keys::deterministic_index_id("vec-idx");
    let target = IndexTarget {
        table_id: tid,
        vidx_id,
        dim,
    };
    let ctx = WriteContext {
        table_id: tid,
        kind: WriteOpKind::VectorCompact,
    };
    let cfg = SpfreshConfig::new(dim, DistanceMetric::Cosine, QuantizerKind::Float32);

    let list_specs = [(0, 4), (1, 5), (2, 6), (3, 7), (4, 8), (5, 9), (6, 10)];
    let (old_manifest, _old_dir_bytes) =
        seed_initial_index(&engine, &target, &ctx, &cfg, &list_specs)?;

    let mut new_dir = CentroidDirectory::new(cfg.clone())?;
    new_dir.next_list_id = 7;
    new_dir.global_version = 2;
    new_dir.entries = vec![DirEntry {
        list_id: 0,
        version: 1,
        count: 4,
        centroid: unit_vec(100, dim),
    }];

    // Interleave already-absent (e.g. cold-only) list IDs 99 and 100 with hot deleted lists.
    // With max_ops = 5, delete-only batches must prepare before publication.
    let outcome = LireOutcome {
        directory: new_dir,
        updated_lists: Vec::new(),
        deleted_list_ids: vec![1, 99, 2, 3, 100, 4, 5, 6],
        moved_records: Vec::new(),
        splits: 0,
        merges: 6,
        reassigned_vectors: 0,
    };
    let manifest_key = VecIndexManifest::meta_key(tid, vidx_id)?;
    let slab = engine.slab_port();
    let initial_inventory = {
        let snap = store.snapshot()?;
        measure_retained_logical_inventory(&snap, &target, None)?
    };
    let plan = PersistPlan {
        manifest_key: &manifest_key,
        outcome: &outcome,
        kv_ops: &[],
        delta_keys_to_clear: &[],
        vector_count: 4,
        list_count: 1,
        next_record_id: old_manifest.next_record_id,
        max_seen_version: 3,
        max_ops: 5,
        max_bytes: 256 * 1024,
    };
    let mut state = PersistState::new(None, Vec::new(), initial_inventory);

    let mut tx_count = 0usize;

    while !state.is_complete(&plan) {
        let invalidated_now = engine.execute_write_tx(tid, &ctx, |tx| {
            stage_tx_batch(tx, &target, &plan, &mut state)
        })?;
        tx_count += 1;
        if invalidated_now {
            assert_eq!(state.del_list_idx, outcome.deleted_list_ids.len());
            engine.drain_lire(&ctx)?;
        } else {
            assert!(!state.dir_written);
            assert_eq!(
                read_manifest(&store.snapshot()?, tid, vidx_id)?,
                old_manifest
            );
        }
        let snap = store.snapshot()?;
        let retained = measure_retained_logical_bytes(&snap, slab.as_ref(), tid, vidx_id)?;
        let persisted = read_manifest(&snap, tid, vidx_id)?;
        assert_eq!(
            persisted.total_bytes,
            retained.total_bytes(),
            "manifest total_bytes must match retained bytes at intermediate tx #{tx_count}"
        );
        assert_eq!(state.final_total_bytes, persisted.total_bytes);
    }

    assert!(tx_count >= 5, "expected >= 5 txs, got {tx_count}");
    assert_eq!(
        state.inventory.hot_extent_bytes,
        initial_inventory
            .hot_extent_bytes
            .saturating_sub(state.extent_bytes_removed)
    );
    assert_eq!(state.inventory.cold_extent_bytes, 0);
    let snap_final = store.snapshot()?;
    let retained_final = measure_retained_logical_bytes(&snap_final, slab.as_ref(), tid, vidx_id)?;
    assert_eq!(retained_final.list_keys, 1);
    assert_eq!(retained_final.raw_keys, 1);
    assert_eq!(state.final_total_bytes, retained_final.total_bytes());
    Ok(())
}

fn seed_vectors(
    engine: &TableEngine,
    store: &Store,
    tid: TableId,
    dim: usize,
    total: i64,
    seed: u64,
) -> Result<()> {
    const BATCH: usize = 8;
    // A background flush can keep chasing individual writes through the delete loop.
    // With no collector, those tiny CoW commits exhaust the 16 MiB tree region.
    // Leave half the soft watermark for the next batch and settle setup before LIRE.
    let watermark = store.overlay_soft_watermark_bytes();
    let mut generation = store.generation()?;
    for start in (0..total).step_by(BATCH) {
        let ops = (start..total)
            .take(BATCH)
            .map(|i| {
                let v = unit_vec(i as u64 + seed, dim);
                BatchWriteOp::Put(make_item("pk-a", i, i, "c", "t", None, Some(v)))
            })
            .collect();
        engine.batch_write(&BatchWriteReq {
            tables: vec![BatchWriteTableOps { table_id: tid, ops }],
        })?;
        let pending = store.overlay_pending_bytes();
        assert!(
            pending < watermark,
            "seed reached background flush watermark"
        );
        assert_eq!(
            store.generation()?,
            generation,
            "unexpected tree commit during seeding"
        );
        if pending >= watermark / 2 {
            generation = store.flush_delta_overlay()?.generation;
        }
    }
    store.flush_delta_overlay()?;
    Ok(())
}

#[test]
fn ambiguous_vector_write_fences_until_reopen_and_replays_once() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("quartz.img");
    let tid = TableId(719);
    let item = |i| make_item("quartz", i, i, "c", "t", None, Some(unit_vec(i as u64, 8)));
    {
        let store = open_store(&path);
        let engine = TableEngine::new_for_test(Arc::clone(&store));
        engine.create_table(&full_schema(tid, "quartz", QuantizationKind::Float32, 8, 4))?;
        store.inject_overlay_wal_sync_failure_after_write()?;
        let ambiguous = put(&engine, tid, item(1)).unwrap_err();
        assert_eq!(ambiguous.kind(), model::ErrorKind::OutcomeUnknown);
        assert!(store.is_fenced());
        let rejected = put(&engine, tid, item(2)).unwrap_err();
        assert_eq!(rejected.kind(), model::ErrorKind::OutcomeUnknown);
    }

    let engine = TableEngine::new_for_test(open_store(&path));
    assert_eq!(
        get(&engine, tid, tkey("quartz", Some(1)), true)?,
        Some(item(1))
    );
    assert!(get(&engine, tid, tkey("quartz", Some(2)), true)?.is_none());
    let report = SpfreshMaintainer::new(&engine).maintain_once(tid, "vec-idx")?;
    assert_eq!(report.compacted_vectors, 1);
    Ok(())
}

#[test]
fn maintain_once_multi_batch_deletions_matches_retained_inventory_and_reopen() -> Result<()> {
    let dir_tmp = tempfile::tempdir()?;
    let img_path = dir_tmp.path().join("spfresh-maintain-once.img");
    // max_write_operations = 32 -> tx_batch_limits gives max_ops = 16, forcing multi-batch
    // deletion whenever maintenance merges away more than ~6 posting lists.
    let limits = Limits {
        max_write_operations: 32,
        ..Limits::default()
    };
    let store = Arc::new(Store::new(
        Group::create_image(&img_path, 32 << 20)?,
        limits.clone(),
    )?);
    let commits = Arc::new(CommitCounterBridge::default());
    let engine = TableEngine::with_bridge_for_test(Arc::clone(&store), commits.clone());

    let tid = TableId(703);
    let dim = 8usize;
    engine.create_table(&full_schema(
        tid,
        "spfresh-e2e-del",
        QuantizationKind::Float32,
        dim as u16,
        4,
    ))?;
    let vidx_id = keys::deterministic_index_id("vec-idx");
    let maint = SpfreshMaintainer::new(&engine);

    // Insert enough vectors to split into > 8 posting lists.
    let total_vecs = 1_100i64;
    seed_vectors(&engine, &store, tid, dim, total_vecs, 1)?;

    let r1 = maint.maintain_once(tid, "vec-idx")?;
    let slab = engine.slab_port();
    let snap1 = store.snapshot()?;
    let retained1 = measure_retained_logical_bytes(&snap1, slab.as_ref(), tid, vidx_id)?;
    let manifest1 = read_manifest(&snap1, tid, vidx_id)?;
    assert_eq!(r1.compacted_vectors, total_vecs as u64);
    assert!(
        manifest1.list_count >= 9,
        "expected >= 9 posting lists so bulk deletion forces multi-batch cleanup, got {}",
        manifest1.list_count
    );
    assert_eq!(r1.segment_bytes, retained1.total_bytes());
    assert_eq!(manifest1.total_bytes, retained1.total_bytes());
    assert_eq!(
        engine.vector_perf_metrics().hot_extent_bytes,
        retained1.hot_extent_bytes
    );
    drop(snap1);

    // Delete almost all vectors so LIRE merges away >= 8 posting lists in one maintenance pass.
    let keep = 12i64;
    for i in keep..total_vecs {
        del(&engine, tid, tkey("pk-a", Some(i)))?;
    }
    let commits_before_del = commits.count();
    let r2 = maint.maintain_once(tid, "vec-idx")?;
    let del_tx_commits = commits.count() - commits_before_del;
    assert!(
        del_tx_commits >= 3,
        "expected multi-batch maintenance commits during bulk delete, got {del_tx_commits}"
    );
    let snap2 = store.snapshot()?;
    let retained2 = measure_retained_logical_bytes(&snap2, slab.as_ref(), tid, vidx_id)?;
    let manifest2 = read_manifest(&snap2, tid, vidx_id)?;
    assert_eq!(r2.compacted_vectors, keep as u64);
    assert!(
        manifest1.list_count - manifest2.list_count >= 8,
        "expected >= 8 deleted lists to exercise multi-batch cleanup (before={}, after={})",
        manifest1.list_count,
        manifest2.list_count
    );
    assert_eq!(r2.segment_bytes, retained2.total_bytes());
    assert_eq!(manifest2.total_bytes, retained2.total_bytes());
    assert_eq!(
        engine.vector_perf_metrics().hot_extent_bytes,
        retained2.hot_extent_bytes
    );
    drop(snap2);

    // Delete the remaining vectors too to verify zero drift down to the final empty list.
    for i in 0..keep {
        del(&engine, tid, tkey("pk-a", Some(i)))?;
    }
    let r3 = maint.maintain_once(tid, "vec-idx")?;
    let snap3 = store.snapshot()?;
    let retained3 = measure_retained_logical_bytes(&snap3, slab.as_ref(), tid, vidx_id)?;
    let manifest3 = read_manifest(&snap3, tid, vidx_id)?;
    assert_eq!(r3.compacted_vectors, 0);
    assert_eq!(manifest3.list_count, 1);
    assert_eq!(retained3.list_keys, 1);
    assert_eq!(retained3.raw_keys, 0);
    assert_eq!(r3.segment_bytes, retained3.total_bytes());
    assert_eq!(manifest3.total_bytes, retained3.total_bytes());
    assert_eq!(
        engine.vector_perf_metrics().hot_extent_bytes,
        retained3.hot_extent_bytes
    );
    drop(snap3);

    // Reopen Store from disk and re-verify persisted manifest matches retained bytes.
    drop(engine);
    drop(store);
    let reopened = Arc::new(Store::new(Group::open(&[img_path])?, limits)?);
    let reopened_engine = TableEngine::new_for_test(Arc::clone(&reopened));
    let snap_reopened = reopened.snapshot()?;
    let retained_reopened = measure_retained_logical_bytes(
        &snap_reopened,
        reopened_engine.slab_port().as_ref(),
        tid,
        vidx_id,
    )?;
    let manifest_reopened = read_manifest(&snap_reopened, tid, vidx_id)?;
    assert_eq!(retained_reopened, retained3);
    assert_eq!(
        manifest_reopened.total_bytes,
        retained_reopened.total_bytes()
    );
    Ok(())
}

#[test]
fn reconciles_already_inflated_manifest_across_quiescent_noop_mutation_and_reopen() -> Result<()> {
    const PRE_UPGRADE_OVERCOUNT_BYTES: u64 = 10 * 1024;

    let dir_tmp = tempfile::tempdir()?;
    let img_path = dir_tmp.path().join("spfresh-reconcile-inflated.img");
    let limits = Limits {
        max_write_operations: 32,
        ..Limits::default()
    };
    let store = Arc::new(Store::new(
        Group::create_image(&img_path, 32 << 20)?,
        limits.clone(),
    )?);
    let engine = TableEngine::new_for_test(Arc::clone(&store));

    let tid = TableId(704);
    let dim = 8usize;
    engine.create_table(&full_schema(
        tid,
        "spfresh-inflated",
        QuantizationKind::Float32,
        dim as u16,
        4,
    ))?;
    let vidx_id = keys::deterministic_index_id("vec-idx");
    let maint = SpfreshMaintainer::new(&engine);

    let total_vecs = 600i64;
    seed_vectors(&engine, &store, tid, dim, total_vecs, 10)?;
    let _ = maint.maintain_once(tid, "vec-idx")?;
    let slab = engine.slab_port();
    let baseline = {
        let snap = store.snapshot()?;
        measure_retained_logical_bytes(&snap, slab.as_ref(), tid, vidx_id)?
    };
    assert!(baseline.list_keys >= 4);

    use super::persist::INVENTORY_VISITS;
    INVENTORY_VISITS.set(0);
    assert_eq!(
        maint.maintain_once(tid, "vec-idx")?.segment_bytes,
        baseline.total_bytes()
    );
    assert_eq!(INVENTORY_VISITS.get(), 0);

    // 1. Simulate a pre-upgrade #1524 inflated manifest (+10 KiB) with no pending deltas.
    let inflated = overwrite_manifest_total_bytes(
        &engine,
        tid,
        vidx_id,
        baseline.total_bytes() + PRE_UPGRADE_OVERCOUNT_BYTES,
    )?;
    assert_eq!(
        inflated.total_bytes,
        baseline.total_bytes() + PRE_UPGRADE_OVERCOUNT_BYTES
    );

    let r_quiescent = maint.maintain_once(tid, "vec-idx")?;
    assert_eq!(r_quiescent.segment_bytes, baseline.total_bytes());
    assert_eq!(
        INVENTORY_VISITS.replace(0),
        baseline.list_keys + baseline.raw_keys
    );
    maint.maintain_once(tid, "vec-idx")?;
    assert_eq!(INVENTORY_VISITS.get(), 0);
    {
        let snap = store.snapshot()?;
        assert_eq!(
            read_manifest(&snap, tid, vidx_id)?.total_bytes,
            baseline.total_bytes()
        );
    }

    // 2. Re-inflate by +10 KiB and run a no-op tombstone delta pass (delete of non-existent key).
    overwrite_manifest_total_bytes(
        &engine,
        tid,
        vidx_id,
        baseline.total_bytes() + PRE_UPGRADE_OVERCOUNT_BYTES,
    )?;
    del(&engine, tid, tkey("pk-a", Some(999_999)))?;
    let r_noop = maint.maintain_once(tid, "vec-idx")?;
    assert_eq!(r_noop.segment_bytes, baseline.total_bytes());
    {
        let snap = store.snapshot()?;
        assert_eq!(
            read_manifest(&snap, tid, vidx_id)?.total_bytes,
            baseline.total_bytes()
        );
    }

    // 3. Re-inflate by +10 KiB and run a real mutating maintenance pass with multi-batch deletes.
    overwrite_manifest_total_bytes(
        &engine,
        tid,
        vidx_id,
        baseline.total_bytes() + PRE_UPGRADE_OVERCOUNT_BYTES,
    )?;
    for i in 20..total_vecs {
        del(&engine, tid, tkey("pk-a", Some(i)))?;
    }
    let r_mut = maint.maintain_once(tid, "vec-idx")?;
    let retained_after = {
        let snap = store.snapshot()?;
        let retained = measure_retained_logical_bytes(&snap, slab.as_ref(), tid, vidx_id)?;
        let manifest = read_manifest(&snap, tid, vidx_id)?;
        assert_eq!(r_mut.segment_bytes, retained.total_bytes());
        assert_eq!(manifest.total_bytes, retained.total_bytes());
        retained
    };

    // 4. Reopen Store from disk and confirm the reconciled manifest survives restart.
    drop(engine);
    drop(store);
    let reopened = Arc::new(Store::new(Group::open(&[img_path])?, limits)?);
    let reopened_engine = TableEngine::new_for_test(Arc::clone(&reopened));
    let snap_reopened = reopened.snapshot()?;
    let retained_reopened = measure_retained_logical_bytes(
        &snap_reopened,
        reopened_engine.slab_port().as_ref(),
        tid,
        vidx_id,
    )?;
    let manifest_reopened = read_manifest(&snap_reopened, tid, vidx_id)?;
    assert_eq!(retained_reopened, retained_after);
    assert_eq!(
        manifest_reopened.total_bytes,
        retained_reopened.total_bytes()
    );
    Ok(())
}

#[test]
fn cold_sealed_lists_removed_and_updated_by_maintenance_deduct_cold_bytes_and_scope_hot_metric()
-> Result<()> {
    let dir_tmp = tempfile::tempdir()?;
    let img_path = dir_tmp.path().join("spfresh-cold-del.img");
    let limits = Limits {
        max_write_operations: 32,
        ..Limits::default()
    };
    let store = Arc::new(Store::new(
        Group::create_image(&img_path, 32 << 20)?,
        limits.clone(),
    )?);
    let engine = TableEngine::new_for_test(Arc::clone(&store));

    let tid = TableId(705);
    let dim = 8usize;
    engine.create_table(&full_schema(
        tid,
        "spfresh-cold-del",
        QuantizationKind::Float32,
        dim as u16,
        4,
    ))?;
    let vidx_id = keys::deterministic_index_id("vec-idx");
    let maint = SpfreshMaintainer::new(&engine);

    let total_vecs = 1_100i64;
    seed_vectors(&engine, &store, tid, dim, total_vecs, 100)?;

    let r1 = maint.maintain_once(tid, "vec-idx")?;
    let slab = engine.slab_port();
    let (retained1, all_list_ids) = {
        let snap = store.snapshot()?;
        let retained = measure_retained_logical_bytes(&snap, slab.as_ref(), tid, vidx_id)?;
        let dir = store_io::load_centroid_directory(&snap, slab.as_ref(), tid, vidx_id)?
            .expect("centroid directory should exist");
        let list_ids: Vec<u32> = dir.entries.iter().map(|e| e.list_id).collect();
        assert_eq!(r1.segment_bytes, retained.total_bytes());
        assert_eq!(
            read_manifest(&snap, tid, vidx_id)?.total_bytes,
            retained.total_bytes()
        );
        assert_eq!(
            engine.vector_perf_metrics().hot_extent_bytes,
            retained.hot_extent_bytes
        );
        assert_eq!(engine.vector_perf_metrics().cold_lrc_segment_bytes, 0);
        (retained, list_ids)
    };
    assert!(
        all_list_ids.len() >= 9,
        "expected >= 9 posting lists, got {}",
        all_list_ids.len()
    );

    // Seal half of the real posting lists to Cold Tier 2, leaving the other half hot.
    let seal_count = all_list_ids.len() / 2;
    let sealed_ids = &all_list_ids[..seal_count];
    let seal = engine.seal_cold_vector_lists(tid, "vec-idx", Some(sealed_ids))?;
    assert_eq!(seal.sealed_lists, seal_count);
    assert!(seal.segment_bytes > 0);
    assert_eq!(seal.deleted_hot_bytes, seal.segment_bytes);

    let retained_sealed = {
        let snap = store.snapshot()?;
        let retained = measure_retained_logical_bytes(&snap, slab.as_ref(), tid, vidx_id)?;
        assert_eq!(retained.cold_lists, seal_count);
        assert_eq!(retained.cold_extent_bytes, seal.segment_bytes);
        assert_eq!(retained.total_bytes(), retained1.total_bytes());
        assert_eq!(
            read_manifest(&snap, tid, vidx_id)?.total_bytes,
            retained.total_bytes()
        );
        assert_eq!(
            engine.vector_perf_metrics().hot_extent_bytes,
            retained.hot_extent_bytes
        );
        assert_eq!(
            engine.vector_perf_metrics().cold_lrc_segment_bytes,
            retained.cold_extent_bytes
        );
        retained
    };

    // Delete almost all vectors so LIRE merges away the sealed cold lists (plus hot lists).
    let keep = 12i64;
    for i in keep..total_vecs {
        del(&engine, tid, tkey("pk-a", Some(i)))?;
    }
    let r2 = maint.maintain_once(tid, "vec-idx")?;
    let retained2 = {
        let snap = store.snapshot()?;
        let retained = measure_retained_logical_bytes(&snap, slab.as_ref(), tid, vidx_id)?;
        let manifest = read_manifest(&snap, tid, vidx_id)?;
        assert!(
            retained.cold_lists < retained_sealed.cold_lists,
            "expected maintenance to remove at least one sealed cold list (before={}, after={})",
            retained_sealed.cold_lists,
            retained.cold_lists
        );
        assert_eq!(r2.segment_bytes, retained.total_bytes());
        assert_eq!(manifest.total_bytes, retained.total_bytes());
        assert_eq!(
            engine.vector_perf_metrics().hot_extent_bytes,
            retained.hot_extent_bytes,
            "hot_extent_bytes must remain strictly scoped to hot posting/raw keys"
        );
        assert_eq!(
            engine.vector_perf_metrics().cold_lrc_segment_bytes,
            retained.cold_extent_bytes
        );
        retained
    };

    // Seal all remaining list(s) to cold, then mutate one vector so LIRE promotes a cold list
    // back to hot — ensuring pruned cold bytes are deducted without double-counting.
    let seal_all = engine.seal_cold_vector_lists(tid, "vec-idx", None)?;
    assert!(seal_all.sealed_lists >= 1);
    assert_eq!(engine.vector_perf_metrics().hot_extent_bytes, 0);
    {
        let snap = store.snapshot()?;
        let retained = measure_retained_logical_bytes(&snap, slab.as_ref(), tid, vidx_id)?;
        assert_eq!(retained.total_bytes(), retained2.total_bytes());
        assert_eq!(retained.hot_extent_bytes, 0);
        assert_eq!(
            engine.vector_perf_metrics().cold_lrc_segment_bytes,
            retained.cold_extent_bytes
        );
    }

    let extra_op = BatchWriteOp::Put(make_item(
        "pk-a",
        total_vecs + 1,
        total_vecs + 1,
        "c",
        "t",
        None,
        Some(unit_vec(99_999, dim)),
    ));
    engine.batch_write(&BatchWriteReq {
        tables: vec![BatchWriteTableOps {
            table_id: tid,
            ops: vec![extra_op],
        }],
    })?;
    let r3 = maint.maintain_once(tid, "vec-idx")?;
    let retained3 = {
        let snap = store.snapshot()?;
        let retained = measure_retained_logical_bytes(&snap, slab.as_ref(), tid, vidx_id)?;
        let manifest = read_manifest(&snap, tid, vidx_id)?;
        assert_eq!(retained.cold_lists, 0);
        assert_eq!(retained.cold_extent_bytes, 0);
        assert_eq!(r3.segment_bytes, retained.total_bytes());
        assert_eq!(manifest.total_bytes, retained.total_bytes());
        assert_eq!(
            engine.vector_perf_metrics().hot_extent_bytes,
            retained.hot_extent_bytes
        );
        assert_eq!(engine.vector_perf_metrics().cold_lrc_segment_bytes, 0);
        retained
    };

    // Reopen Store from disk and re-verify persisted manifest matches retained bytes.
    drop(engine);
    drop(store);
    let reopened = Arc::new(Store::new(Group::open(&[img_path])?, limits)?);
    let reopened_engine = TableEngine::new_for_test(Arc::clone(&reopened));
    let snap_reopened = reopened.snapshot()?;
    let retained_reopened = measure_retained_logical_bytes(
        &snap_reopened,
        reopened_engine.slab_port().as_ref(),
        tid,
        vidx_id,
    )?;
    let manifest_reopened = read_manifest(&snap_reopened, tid, vidx_id)?;
    assert_eq!(retained_reopened, retained3);
    assert_eq!(
        manifest_reopened.total_bytes,
        retained_reopened.total_bytes()
    );
    Ok(())
}

#[test]
fn stage_tx_batch_atomically_deducts_pruned_cold_extents_and_reconciles_inflated_manifest()
-> Result<()> {
    let dir_tmp = tempfile::tempdir()?;
    let img_path = dir_tmp.path().join("spfresh-cold-step-boundary.img");
    let store = open_store(&img_path);
    let engine = TableEngine::new_for_test(Arc::clone(&store));

    let tid = TableId(706);
    let dim = 16usize;
    engine.create_table(&full_schema(
        tid,
        "spfresh-cold-step",
        QuantizationKind::Float32,
        dim as u16,
        4,
    ))?;
    let vidx_id = keys::deterministic_index_id("vec-idx");
    let target = IndexTarget {
        table_id: tid,
        vidx_id,
        dim,
    };
    let ctx = WriteContext {
        table_id: tid,
        kind: WriteOpKind::VectorCompact,
    };
    let cfg = SpfreshConfig::new(dim, DistanceMetric::Cosine, QuantizerKind::Float32);

    let list_specs = [(0, 4), (1, 5), (2, 6), (3, 7), (4, 8), (5, 9)];
    let (old_manifest, _old_dir_bytes) =
        seed_initial_index(&engine, &target, &ctx, &cfg, &list_specs)?;

    // Seal lists 1 and 2 to Cold Tier 2, leaving lists 0, 3, 4, 5 hot.
    let seal = engine.seal_cold_vector_lists(tid, "vec-idx", Some(&[1, 2]))?;
    assert_eq!(seal.sealed_lists, 2);
    assert!(seal.segment_bytes > 0);

    // Inflate the persisted manifest by +10 KiB to confirm stage_tx_batch reconciles against
    // the retained logical inventory rather than carrying forward old_manifest.total_bytes.
    overwrite_manifest_total_bytes(&engine, tid, vidx_id, old_manifest.total_bytes + 10 * 1024)?;

    let slab = engine.slab_port();
    let (initial_inventory, updated_cold_manifest, removed_cold_ptrs, expected_cold_removed) = {
        let snap = store.snapshot()?;
        let mut cold_m = load_cold_manifest_snap(&snap, slab.as_ref(), tid, vidx_id)?
            .expect("sealed lists should create ColdVectorManifest");
        let inv = measure_retained_logical_inventory(&snap, &target, Some(&cold_m))?;
        // Prune sealed list 2 (to be deleted), keeping sealed list 1 retained in ColdVectorManifest.
        let pruned = cold_m
            .lists
            .remove(&2)
            .expect("list 2 should be in ColdVectorManifest");
        let pruned_bytes = pruned.logical_bytes();
        let mut ptrs = vec![pruned.posting_ptr];
        ptrs.extend(pruned.raw_ptrs);
        (inv, Some(cold_m), ptrs, pruned_bytes)
    };
    assert!(expected_cold_removed > 0);

    // Keep hot list 0 and cold list 1; delete cold list 2 and hot lists 3, 4, 5 across batches.
    let mut new_dir = CentroidDirectory::new(cfg.clone())?;
    new_dir.next_list_id = 6;
    new_dir.global_version = 2;
    new_dir.entries = vec![
        DirEntry {
            list_id: 0,
            version: 1,
            count: 4,
            centroid: unit_vec(100, dim),
        },
        DirEntry {
            list_id: 1,
            version: 1,
            count: 5,
            centroid: unit_vec(101, dim),
        },
    ];
    let outcome = LireOutcome {
        directory: new_dir,
        updated_lists: Vec::new(),
        deleted_list_ids: vec![2, 3, 4, 5],
        moved_records: Vec::new(),
        splits: 0,
        merges: 4,
        reassigned_vectors: 0,
    };

    let manifest_key = VecIndexManifest::meta_key(tid, vidx_id)?;
    let plan = PersistPlan {
        manifest_key: &manifest_key,
        outcome: &outcome,
        kv_ops: &[],
        delta_keys_to_clear: &[],
        vector_count: 9,
        list_count: 2,
        next_record_id: old_manifest.next_record_id,
        max_seen_version: 3,
        max_ops: 5, // Force staging before the directory switch.
        max_bytes: 256 * 1024,
    };
    let mut state = PersistState::new(updated_cold_manifest, removed_cold_ptrs, initial_inventory);

    let mut tx_count = 0usize;
    while !state.is_complete(&plan) {
        let invalidated_now = engine.execute_write_tx(tid, &ctx, |tx| {
            stage_tx_batch(tx, &target, &plan, &mut state)
        })?;
        tx_count += 1;
        if !invalidated_now {
            assert!(!state.dir_written);
            let snap = store.snapshot()?;
            assert_eq!(
                measure_retained_logical_inventory(
                    &snap,
                    &target,
                    load_cold_manifest_snap(&snap, slab.as_ref(), tid, vidx_id)?.as_ref()
                )?,
                initial_inventory
            );
            continue;
        }
        assert!(state.dir_written);
        engine.drain_lire(&ctx)?;
        let snap = store.snapshot()?;
        let retained = measure_retained_logical_bytes(&snap, slab.as_ref(), tid, vidx_id)?;
        let persisted = read_manifest(&snap, tid, vidx_id)?;
        assert_eq!(
            persisted.total_bytes,
            retained.total_bytes(),
            "manifest total_bytes must match retained hot+cold+dir inventory at tx #{tx_count}"
        );
        assert_eq!(state.final_total_bytes, persisted.total_bytes);
    }

    assert!(tx_count >= 3, "expected >= 3 txs, got {tx_count}");
    assert_eq!(
        state.inventory.cold_extent_bytes,
        initial_inventory
            .cold_extent_bytes
            .saturating_sub(expected_cold_removed)
    );
    assert_eq!(
        state.inventory.hot_extent_bytes,
        initial_inventory
            .hot_extent_bytes
            .saturating_sub(state.extent_bytes_removed)
    );
    let snap_final = store.snapshot()?;
    let retained_final = measure_retained_logical_bytes(&snap_final, slab.as_ref(), tid, vidx_id)?;
    assert_eq!(retained_final.list_keys, 1);
    assert_eq!(retained_final.cold_lists, 1);
    assert_eq!(state.final_total_bytes, retained_final.total_bytes());
    Ok(())
}

#[test]
fn cold_bytes_reopen_and_dense_prune_preserve_other_index() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("cold-bytes-dense-reopen.img");
    let store = open_store(&path);
    let engine = TableEngine::new_for_test(Arc::clone(&store));
    let table_a = TableId(707);
    let table_b = TableId(708);
    let index_name = "vec-idx";
    let index_id = keys::deterministic_index_id(index_name);
    let dim = 8;
    let large_count = 32;
    for (table, name, count) in [
        (table_a, "cold-bytes-a", large_count),
        (table_b, "cold-bytes-b", 4),
    ] {
        engine.create_table(&full_schema(table, name, QuantizationKind::Float32, dim, 4))?;
        for i in 0..count {
            let vector = unit_vec(table.get() + i as u64, usize::from(dim));
            put(
                &engine,
                table,
                make_item("pk", i, i, "c", "t", None, Some(vector)),
            )?;
        }
        SpfreshMaintainer::new(&engine).maintain_once(table, index_name)?;
    }
    let a = engine.seal_cold_vector_lists(table_a, index_name, None)?;
    assert!(a.segment_bytes > 0);
    drop(engine);
    drop(store);

    let store = open_store(&path);
    let slab = Arc::new(SlabFabric::open_embedded_container(
        store.block_container(),
        None,
    )?);
    let engine = TableEngine::new(
        Arc::clone(&store),
        slab.clone(),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );
    assert_eq!(
        engine.vector_perf_metrics().cold_lrc_segment_bytes,
        a.segment_bytes
    );
    let a_cold = load_cold_manifest_snap(&store.snapshot()?, slab.as_ref(), table_a, index_id)?
        .expect("reopened index A must still have cold extents");
    let b = engine.seal_cold_vector_lists(table_b, index_name, None)?;
    assert!(b.segment_bytes > 0 && b.segment_bytes < a.segment_bytes);
    assert_eq!(
        engine.vector_perf_metrics().cold_lrc_segment_bytes,
        a.segment_bytes + b.segment_bytes
    );

    for i in 0..large_count {
        del(&engine, table_a, tkey("pk", Some(i)))?;
    }
    SpfreshMaintainer::new(&engine).maintain_once(table_a, index_name)?;
    let snap = store.snapshot()?;
    assert!(load_cold_manifest_snap(&snap, slab.as_ref(), table_a, index_id)?.is_none());
    let b_cold = load_cold_manifest_snap(&snap, slab.as_ref(), table_b, index_id)?
        .expect("index B must retain its cold extents");
    assert_eq!(b_cold.total_logical_bytes(), b.segment_bytes);
    assert_eq!(
        engine.vector_perf_metrics().cold_lrc_segment_bytes,
        b.segment_bytes
    );
    for extent in a_cold.lists.into_values() {
        for ptr in std::iter::once(extent.posting_ptr).chain(extent.raw_ptrs) {
            assert!(slab.cas_index().lookup_live_ptr(ptr.content_id).is_none());
        }
    }
    Ok(())
}

#[test]
fn cold_bytes_reopen_and_sparse_prune_and_table_delete() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("cold-bytes-sparse-delete.img");
    let store = open_store(&path);
    let engine = TableEngine::new_for_test(Arc::clone(&store));
    let table = TableId(709);
    let index_name = "splade_idx";
    let index_id = keys::deterministic_index_id(index_name);
    engine.create_table(&hybrid_schema(table, "cold-bytes-sparse"))?;
    for (sk, term) in [(1, 1), (2, 2)] {
        put(
            &engine,
            table,
            [
                ("pk".into(), AttributeValue::S("pk".into())),
                ("sk".into(), AttributeValue::N(sk.to_string())),
                ("sv".into(), AttributeValue::SparseVector(vec![(term, 1.0)])),
            ]
            .into_iter()
            .collect(),
        )?;
    }
    let seal = engine.seal_cold_sparse_lists(table, index_name, None)?;
    assert_eq!(seal.sealed_lists, 2);
    assert!(seal.segment_bytes > 0);
    assert_eq!(
        engine.vector_perf_metrics().cold_lrc_segment_bytes,
        seal.segment_bytes
    );
    drop(engine);
    drop(store);

    let store = open_store(&path);
    let slab = Arc::new(SlabFabric::open_embedded_container(
        store.block_container(),
        None,
    )?);
    let engine = TableEngine::new(
        Arc::clone(&store),
        slab.clone(),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );
    assert_eq!(
        engine.vector_perf_metrics().cold_lrc_segment_bytes,
        seal.segment_bytes
    );
    let cold = load_cold_sparse_manifest_snap(&store.snapshot()?, slab.as_ref(), table, index_id)?
        .expect("reopened sparse index must have a cold manifest");
    let first = cold.buckets[&keys::sparse_bucket_id(1)][0];
    let second = cold.buckets[&keys::sparse_bucket_id(2)][0];

    del(&engine, table, tkey("pk", Some(1)))?;
    assert_eq!(
        engine.vector_perf_metrics().cold_lrc_segment_bytes,
        u64::from(second.raw_len)
    );
    assert!(slab.cas_index().lookup_live_ptr(first.content_id).is_none());

    engine.delete_table(table)?;
    assert_eq!(engine.vector_perf_metrics().cold_lrc_segment_bytes, 0);
    assert!(
        slab.cas_index()
            .lookup_live_ptr(second.content_id)
            .is_none()
    );
    let table_prefix = keys::table_prefix(table)?;
    assert!(
        store
            .snapshot()?
            .scan_prefix(&table_prefix, None, 1)?
            .entries
            .is_empty()
    );
    Ok(())
}

#[test]
fn interrupted_hot_append_recovers_after_restart_and_promotion() -> Result<()> {
    use crate::test_support::{K4TableCluster, assert_zero_residual_storage, vec_req};
    use contracts::table::VectorSearchPort;

    const ROOT: &str = "SPFRESH_LIRE_RECOVERY_ROOT";
    const TAG: &str = "lire-append";
    const DIM: usize = 1024;
    let tid = TableId(720);
    let vidx_id = keys::deterministic_index_id("vec-idx");
    let mut first = vec![0.0; DIM];
    first[0] = 1.0;
    let mut second = vec![0.0; DIM];
    second[1] = 1.0;
    let query = vec_req(tid, "vec-idx", first.clone(), 2);
    const DELETE_SHARD: usize = 3;
    let b = tkey("b", Some(2));
    let map = keys::spfresh_map_key(tid, vidx_id, &b.encode_composite_key()?)?;
    let delta = keys::vec_delta_key(tid, vidx_id, &b)?;
    let check = |engine: &TableEngine, shard: usize| -> Result<()> {
        let result = engine.vector_query(&query)?;
        assert!(result.probed_lists > 0);
        let hits: Vec<_> = result.hits.into_iter().map(|h| (h.key, h.score)).collect();
        let mut expected = vec![(tkey("a", Some(1)), 0.0)];
        if shard != DELETE_SHARD {
            expected.push((b.clone(), 1.0));
        }
        assert_eq!(hits, expected);
        Ok(())
    };
    if let Some(root) = std::env::var_os(ROOT) {
        let root = std::path::PathBuf::from(root);
        let cluster = K4TableCluster::open_at(TAG, Some(&root), true)?;
        for (shard, engine) in cluster.primary_engines.iter().enumerate() {
            if shard % 2 == 1 {
                engine.activate_vector_directory_format()?;
            }
            check(engine, shard)?;
            let deleted_id = if shard == DELETE_SHARD {
                let snap = engine.store().snapshot()?;
                let entry = crate::engine::codec::SpfreshMapEntry::decode(
                    &snap.get(&map)?.expect("replayed map"),
                )?;
                Some(keys::spfresh_id_key(tid, vidx_id, entry.record_id)?)
            } else {
                None
            };
            let report = SpfreshMaintainer::new(engine).maintain_once(tid, "vec-idx")?;
            assert_eq!(
                report.compacted_vectors,
                if deleted_id.is_some() { 1 } else { 2 }
            );
            for replica in [engine, &cluster.follower_engines[shard]] {
                check(replica, shard)?;
                let snap = replica.store().snapshot()?;
                if let Some(id) = &deleted_id {
                    assert!(snap.get(&map)?.is_none());
                    assert!(snap.get(id)?.is_none());
                }
                assert!(snap.get(&keys::lire_commit_key(tid)?)?.is_none());
                for prefix in [
                    keys::LireKeys::new(tid, vidx_id)?.prefix,
                    keys::vec_delta_index_prefix(tid, vidx_id)?,
                    keys::spfresh_dir_release_prefix(tid, vidx_id)?,
                ] {
                    assert!(snap.scan_prefix(&prefix, None, 1)?.entries.is_empty());
                }
                let retained =
                    measure_retained_logical_bytes(&snap, cluster.slab.as_ref(), tid, vidx_id)?;
                assert_eq!((retained.list_keys, retained.raw_keys), (1, 1));
                assert_eq!(report.segment_bytes, retained.total_bytes());
            }
            engine.delete_table(tid)?;
        }
        assert_zero_residual_storage(&cluster.primary_stores, &[tid], &cluster.slab)?;
        assert_zero_residual_storage(&cluster.follower_stores, &[tid], &cluster.slab)?;
        return model::fs::atomic_write(&root.join("verified"), b"ok", Some(0o600));
    }

    let mut cluster = K4TableCluster::new(TAG)?;
    assert!(cluster.shard_count() >= 4);
    for (shard, engine) in cluster.primary_engines.iter().enumerate() {
        engine.create_table(&full_schema(
            tid,
            TAG,
            QuantizationKind::Float32,
            DIM as u16,
            1,
        ))?;
        put(
            engine,
            tid,
            make_item("a", 1, 1, "c", "t", None, Some(first.clone())),
        )?;
        let maint = SpfreshMaintainer::new(engine);
        maint.maintain_once(tid, "vec-idx")?;
        put(
            engine,
            tid,
            make_item("b", 2, 2, "c", "t", None, Some(second.clone())),
        )?;
        let (target, config) = maint.resolve_index(tid, "vec-idx")?;
        let snap = engine.store().snapshot()?;
        let old = super::load_index_state(&snap, cluster.slab.as_ref(), &target, config)?;
        let batch = super::collect_delta_batch(&snap, &target, &old.old_manifest, None, 64 * 1024)?;
        let (outcome, cold, ptrs) = super::apply_delta_mutations(
            engine,
            &snap,
            &target,
            &old.dir,
            old.cold_manifest,
            &batch,
        )?;
        assert_eq!(outcome.updated_lists[0].list_id, old.dir.entries[0].list_id);
        assert_eq!(outcome.updated_lists[0].len(), 2);
        let kv = super::build_kv_ops(&snap, &target, &batch, &outcome.moved_records)?;
        drop(snap);
        let plan = PersistPlan {
            manifest_key: &old.manifest_key,
            outcome: &outcome,
            kv_ops: &kv.ops,
            delta_keys_to_clear: &batch.delta_keys_to_clear,
            vector_count: 2,
            list_count: 1,
            next_record_id: batch.next_record_id,
            max_seen_version: kv.max_seen_version,
            max_ops: 5,
            max_bytes: 64 * 1024,
        };
        let ctx = WriteContext {
            table_id: tid,
            kind: WriteOpKind::VectorCompact,
        };
        let mut state = PersistState::new(cold, ptrs, old.retained_inventory);
        // Inject process loss after the first pair, during mapping writes, and
        // immediately after committing the directory but before installation.
        let stop_after = match shard {
            0 => 1,
            1 => 2,
            _ => 2 + kv.ops.len(),
        };
        for _ in 0..stop_after {
            engine.execute_write_tx(tid, &ctx, |tx| {
                stage_tx_batch(tx, &target, &plan, &mut state)
            })?;
        }
        assert_eq!(state.dir_written, shard >= 2);
        let snap = engine.store().snapshot()?;
        assert!(snap.get(&keys::lire_commit_key(tid)?)?.is_some());
        let live = store_io::load_posting_list(
            &snap,
            cluster.slab.as_ref(),
            tid,
            vidx_id,
            old.dir.entries[0].list_id,
        )?;
        assert_eq!(live.len(), 1);
        if shard == DELETE_SHARD {
            let staged = keys::LireKeys::new(tid, vidx_id)?.staged(&map)?;
            assert!(snap.get(&staged)?.is_some() && snap.get(&map)?.is_none());
            drop(snap);
            // Keep the row visible so a stale posting would still be a hit.
            put(engine, tid, make_item("b", 2, 2, "c", "t", None, None))?;
            assert_eq!(
                engine.store().snapshot()?.get(&delta)?.as_deref(),
                Some(crate::engine::codec::encode_vec_delta_tombstone().as_slice())
            );
        }
    }
    let dir = cluster._owned_dir.take().unwrap();
    drop(cluster);
    let module = module_path!().split_once("::").unwrap().1;
    let status = std::process::Command::new(std::env::current_exe()?)
        .arg("--exact")
        .arg(format!(
            "{module}::interrupted_hot_append_recovers_after_restart_and_promotion"
        ))
        .env(ROOT, dir.path())
        .status()?;
    assert!(status.success() && dir.path().join("verified").is_file());
    Ok(())
}

#[test]
fn interrupted_delete_only_publication_recovers_before_maintenance() -> Result<()> {
    use crate::test_support::{
        K4TableCluster, assert_zero_residual_storage, slab_live_extent_count, vec_req,
    };
    use contracts::table::VectorSearchPort;
    const ROOT: &str = "SPFRESH_DELETE_RECOVERY_ROOT";
    const TAG: &str = "lire-delete";
    let tid = TableId(721);
    let index = keys::deterministic_index_id("vec-idx");
    let ctx = WriteContext {
        table_id: tid,
        kind: WriteOpKind::VectorCompact,
    };
    let dim = 64;
    let query = vec_req(tid, "vec-idx", unit_vec(77, dim), 1);
    if let Some(root) = std::env::var_os(ROOT) {
        let root = std::path::PathBuf::from(root);
        let cluster = K4TableCluster::open_at(TAG, Some(&root), true)?;
        for (shard, engine) in cluster.primary_engines.iter().enumerate() {
            engine.activate_vector_directory_format()?;
            for replica in [engine, &cluster.follower_engines[shard]] {
                let snap = replica.store().snapshot()?;
                assert!(snap.get(&keys::lire_commit_key(tid)?)?.is_none());
                for prefix in [
                    keys::LireKeys::new(tid, index)?.prefix,
                    keys::spfresh_dir_release_prefix(tid, index)?,
                ] {
                    assert!(snap.scan_prefix(&prefix, None, 1)?.entries.is_empty());
                }
                let retained =
                    measure_retained_logical_bytes(&snap, cluster.slab.as_ref(), tid, index)?;
                let count = if shard < 2 { 5 } else { 1 };
                assert_eq!((retained.list_keys, retained.raw_keys), (count, count));
                let manifest = read_manifest(&snap, tid, index)?;
                assert_eq!(manifest.total_bytes, retained.total_bytes());
                assert_eq!(manifest.list_count as usize, count);
                if shard >= 2 {
                    let hits = replica.vector_query(&query)?.hits;
                    assert_eq!(hits.len(), 1);
                    assert_eq!(hits[0].key, tkey("live", Some(1)));
                    assert!(hits[0].score.abs() < 1e-5);
                }
            }
            // After the two rolled-back tables are dropped, all remaining
            // live rows, lists and directories fit inline.
            if shard == 3 {
                assert_eq!(slab_live_extent_count(&cluster.slab), 0);
            }
            engine.delete_table(tid)?;
        }
        assert_zero_residual_storage(&cluster.primary_stores, &[tid], &cluster.slab)?;
        assert_zero_residual_storage(&cluster.follower_stores, &[tid], &cluster.slab)?;
        return model::fs::atomic_write(&root.join("verified"), b"ok", Some(0o600));
    }
    let mut cluster = K4TableCluster::new(TAG)?;
    assert!(cluster.shard_count() >= 4);
    for (shard, engine) in cluster.primary_engines.iter().enumerate() {
        engine.create_table(&full_schema(
            tid,
            TAG,
            QuantizationKind::Float32,
            dim as u16,
            1,
        ))?;
        put(
            engine,
            tid,
            make_item("live", 1, 1, "c", "t", None, Some(query.vector.clone())),
        )?;
        let maint = SpfreshMaintainer::new(engine);
        maint.maintain_once(tid, "vec-idx")?;
        let (target, config) = maint.resolve_index(tid, "vec-idx")?;
        let old = super::load_index_state(
            &engine.store().snapshot()?,
            cluster.slab.as_ref(),
            &target,
            config,
        )?;
        let mut dir = old.dir.clone();
        let mut manifest = old.old_manifest;
        let mut ids = Vec::new();
        // Add four spilled lists without changing the real survivor's map.
        for id in 10..14 {
            let list = build_posting_list(&dir.config, id, 1, u64::from(id) * 100, 32)?;
            ids.push(id);
            dir.entries.push(DirEntry {
                list_id: id,
                version: 1,
                count: 32,
                centroid: list.centroid.clone(),
            });
            engine.execute_write_tx(tid, &ctx, |tx| {
                store_io::write_posting_list(tx, tid, index, &list)
            })?;
        }
        dir.next_list_id = 14;
        engine.execute_write_tx(tid, &ctx, |tx| {
            store_io::write_centroid_directory_tx(tx, tid, index, &dir)
        })?;
        let inventory =
            measure_retained_logical_inventory(&engine.store().snapshot()?, &target, None)?;
        manifest.list_count = 5;
        manifest.vector_count += 128;
        manifest.total_bytes = inventory.total_bytes();
        engine.execute_write_tx(tid, &ctx, |tx| {
            tx.put(&old.manifest_key, &manifest.encode())
        })?;
        let mut directory = old.dir;
        directory.next_list_id = dir.next_list_id;
        directory.global_version += 1;
        let outcome = LireOutcome {
            directory,
            updated_lists: vec![],
            deleted_list_ids: ids,
            moved_records: vec![],
            splits: 0,
            merges: 4,
            reassigned_vectors: 0,
        };
        let plan = PersistPlan {
            manifest_key: &old.manifest_key,
            outcome: &outcome,
            kv_ops: &[],
            delta_keys_to_clear: &[],
            vector_count: 1,
            list_count: 1,
            next_record_id: manifest.next_record_id,
            max_seen_version: manifest.next_record_version,
            max_ops: 5,
            max_bytes: 64 * 1024,
        };
        let mut state = PersistState::new(None, vec![], inventory);
        while !state.dir_written {
            engine.execute_write_tx(tid, &ctx, |tx| {
                stage_tx_batch(tx, &target, &plan, &mut state)
            })?;
            if shard == 0 || (shard == 1 && state.del_list_idx == 4) {
                break;
            }
        }
        assert_eq!(state.dir_written, shard >= 2);
        assert!(
            engine
                .store()
                .snapshot()?
                .get(&keys::lire_commit_key(tid)?)?
                .is_some()
        );
        if shard == 3 {
            TableEngine::interrupt_lire_after(2);
            assert!(engine.recover_lire(&ctx).is_err());
        }
    }
    let dir = cluster._owned_dir.take().unwrap();
    drop(cluster);
    let module = module_path!().split_once("::").unwrap().1;
    let status = std::process::Command::new(std::env::current_exe()?)
        .arg("--exact")
        .arg(format!(
            "{module}::interrupted_delete_only_publication_recovers_before_maintenance"
        ))
        .env(ROOT, dir.path())
        .status()?;
    assert!(status.success() && dir.path().join("verified").is_file());
    Ok(())
}

#[test]
fn lire_visits_each_slab_replacement_once_and_resumes_mid_page() -> Result<()> {
    use crate::engine::codec::encode_raw_or_slab_owned_tx;
    use crate::test_support::{
        K4TableCluster, assert_zero_residual_storage, slab_live_extent_count,
    };
    let mut cluster = K4TableCluster::new("lire-pages")?;
    let tid = TableId(722);
    let index = keys::deterministic_index_id("vec-idx");
    let ctx = WriteContext {
        table_id: tid,
        kind: WriteOpKind::VectorCompact,
    };
    let log = keys::LireKeys::new(tid, index)?;
    for (shard, count) in [1, 128, 256, 128].into_iter().enumerate() {
        let engine = &cluster.primary_engines[shard];
        engine.create_table(&full_schema(
            tid,
            "lire-pages",
            QuantizationKind::Float32,
            8,
            1,
        ))?;
        for start in (0..count).step_by(16) {
            engine.execute_write_tx(tid, &ctx, |tx| {
                for id in start..(start + 16).min(count) {
                    let live = keys::vec_raw_extent_key(tid, index, id)?;
                    let stored = encode_raw_or_slab_owned_tx(tx, vec![42; 8192], None)?;
                    tx.put(&live, &stored)?;
                    tx.put(&log.staged(&live)?, b"replacement")?;
                }
                tx.mark_lire(tid, index, true)
            })?;
        }
        assert!(slab_live_extent_count(&cluster.slab) > 0);
        TableEngine::take_lire_visits();
        if shard == 3 {
            TableEngine::interrupt_lire_after(64);
            assert!(engine.recover_lire(&ctx).is_err());
            assert_eq!(TableEngine::take_lire_visits(), 128);
            cluster.restart();
            cluster.primary_engines[shard].recover_lire(&ctx)?;
            assert_eq!(TableEngine::take_lire_visits(), 64);
        } else {
            engine.recover_lire(&ctx)?;
            assert_eq!(TableEngine::take_lire_visits(), count as usize);
        }
        assert_eq!(slab_live_extent_count(&cluster.slab), 0);
        for replica in [
            &cluster.primary_engines[shard],
            &cluster.follower_engines[shard],
        ] {
            let snap = replica.store().snapshot()?;
            assert!(snap.scan_prefix(&log.prefix, None, 1)?.entries.is_empty());
            assert!(
                snap.scan_prefix(&keys::spfresh_dir_release_prefix(tid, index)?, None, 1)?
                    .entries
                    .is_empty()
            );
            for id in 0..count {
                assert_eq!(
                    snap.get(&keys::vec_raw_extent_key(tid, index, id)?)?
                        .as_deref(),
                    Some(b"replacement".as_slice())
                );
            }
        }
        cluster.primary_engines[shard].delete_table(tid)?;
    }
    assert_zero_residual_storage(&cluster.primary_stores, &[tid], &cluster.slab)?;
    assert_zero_residual_storage(&cluster.follower_stores, &[tid], &cluster.slab)?;
    Ok(())
}

#[test]
fn bounded_delta_windows_survive_restart_and_follower_promotion() -> Result<()> {
    use crate::test_support::{
        K4TableCluster, ReplicatedTableKvBridge, assert_zero_residual_storage, vec_req,
    };
    use contracts::table::VectorSearchPort;
    const ROOT: &str = "SPFRESH_WINDOW_RECOVERY_ROOT";
    const TAG: &str = "windows";
    // Overflow the default K4 transaction budget with a small number of rows.
    const DIM: usize = 3072;
    const ROWS: i64 = 40;
    let tid = TableId(723);
    let index = keys::deterministic_index_id("vec-idx");
    let prefix = keys::vec_delta_index_prefix(tid, index)?;

    if let Some(root) = std::env::var_os(ROOT) {
        let root = std::path::PathBuf::from(root);
        let cluster = K4TableCluster::open_at(TAG, Some(&root), true)?;
        for (shard, engine) in cluster.primary_engines.iter().enumerate() {
            let maint = SpfreshMaintainer::new(engine);
            let first = read_manifest(&engine.store().snapshot()?, tid, index)?.vector_count as i64;
            assert!((1..ROWS).contains(&first));
            let mut replacement_score = None;
            for compacted in [first, ROWS] {
                for replica in [engine, &cluster.follower_engines[shard]] {
                    let snap = replica.store().snapshot()?;
                    assert_eq!(
                        read_manifest(&snap, tid, index)?.vector_count,
                        compacted as u64
                    );

                    let pending = snap.scan_prefix(&prefix, None, ROWS as usize + 1)?;
                    assert_eq!(pending.entries.len(), (ROWS - compacted) as usize);
                    for (i, (key, value)) in (compacted..ROWS).zip(&pending.entries) {
                        assert_eq!(
                            *key,
                            keys::vec_delta_key(tid, index, &tkey("row", Some(i)))?
                        );
                        assert_eq!(
                            *value,
                            crate::engine::codec::encode_vec_delta_live(&unit_vec(i as u64, DIM))?
                        );
                    }
                    // Row zero was overwritten. The remaining rows must win
                    // their own searches both as deltas and as postings.
                    for i in std::iter::once(0).chain(first..ROWS) {
                        let seed = if i == 0 { 777 } else { i as u64 };
                        let query = vec_req(tid, "vec-idx", unit_vec(seed, DIM), 1);
                        let hits = replica.vector_query(&query)?.hits;
                        assert_eq!(hits.len(), 1);
                        assert_eq!(hits[0].key, tkey("row", Some(i)));
                        assert!(hits[0].score.abs() < 1e-5);
                        if i == 0 {
                            assert_eq!(
                                hits[0].score,
                                *replacement_score.get_or_insert(hits[0].score)
                            );
                        }
                    }
                }
                if compacted == first {
                    assert_eq!(
                        maint.maintain_once(tid, "vec-idx")?.compacted_vectors,
                        ROWS as u64
                    );
                }
            }
            super::persist::INVENTORY_VISITS.set(0);
            put(
                engine,
                tid,
                make_item("row", ROWS, ROWS, "c", "t", None, Some(unit_vec(42, DIM))),
            )?;
            assert_eq!(
                maint.maintain_once(tid, "vec-idx")?.compacted_vectors,
                ROWS as u64 + 1
            );
            assert_eq!(super::persist::INVENTORY_VISITS.get(), 0);
            engine.delete_table(tid)?;
        }
        assert_zero_residual_storage(&cluster.primary_stores, &[tid], &cluster.slab)?;
        assert_zero_residual_storage(&cluster.follower_stores, &[tid], &cluster.slab)?;
        return model::fs::atomic_write(&root.join("verified"), b"ok", Some(0o600));
    }

    struct StopAfterWindow {
        replica: Arc<ReplicatedTableKvBridge>,
        armed: std::sync::atomic::AtomicBool,
    }
    impl KvDurabilityPort for StopAfterWindow {
        fn before_write(&self, id: u64) -> Result<()> {
            self.replica.before_write(id)
        }
        fn commit_kv_ops(&self, id: u64, ops: &[u8]) -> Result<bool> {
            self.replica.commit_kv_ops(id, ops)
        }
        fn commit_kv_ops_with_generation(&self, id: u64, ops: &[u8]) -> Result<Option<u64>> {
            self.replica.commit_kv_ops_with_generation(id, ops)
        }
        fn after_commit(&self, id: u64, generation: u64) -> Result<()> {
            self.replica.after_commit(id, generation)?;
            if self.armed.swap(false, Ordering::Relaxed) {
                return Err(model::Error::backend_message("window interrupted"));
            }
            Ok(())
        }
    }
    let mut cluster = K4TableCluster::new(TAG)?;
    assert!(cluster.shard_count() >= 4);
    for (store, follower) in cluster.primary_stores.iter().zip(&cluster.follower_stores) {
        let stop = Arc::new(StopAfterWindow {
            replica: ReplicatedTableKvBridge::primary(store.clone(), follower.clone()),
            armed: Default::default(),
        });
        let engine = &TableEngine::with_bridge(
            store.clone(),
            stop.clone(),
            cluster.slab.clone(),
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        );
        engine.create_table(&full_schema(
            tid,
            TAG,
            QuantizationKind::Float32,
            DIM as u16,
            1,
        ))?;
        let maint = SpfreshMaintainer::new(engine);
        let (target, _) = maint.resolve_index(tid, "vec-idx")?;
        let (_, budget) = super::tx_batch_limits(engine);
        for i in 0..ROWS {
            put(
                engine,
                tid,
                make_item("row", i, i, "c", "t", None, Some(unit_vec(i as u64, DIM))),
            )?;
        }
        let batch = super::collect_delta_batch(
            &store.snapshot()?,
            &target,
            &VecIndexManifest::default(),
            None,
            budget,
        )?;
        assert!(batch.resume.is_some());
        let retained = batch
            .delta_keys_to_clear
            .iter()
            .map(|d| d.key.capacity() + d.vector.as_ref().unwrap().capacity() * size_of::<f32>())
            .sum::<usize>();
        assert!(retained <= budget);
        let replacement = unit_vec(777, DIM);
        let first = &batch.delta_keys_to_clear[0];
        assert_eq!(
            first.key,
            keys::vec_delta_key(tid, target.vidx_id, &tkey("row", Some(0)))?
        );
        put(
            engine,
            tid,
            make_item("row", 0, 0, "c", "t", None, Some(replacement.clone())),
        )?;
        let ctx = WriteContext {
            table_id: tid,
            kind: WriteOpKind::VectorCompact,
        };
        super::clear_delta_keys(engine, tid, &ctx, std::slice::from_ref(first), None)?;
        assert_eq!(
            store.snapshot()?.get(&first.key)?.as_deref(),
            Some(crate::engine::codec::encode_vec_delta_live(&replacement)?.as_slice())
        );
        let expected_first_window = batch.pending_upserts.len() as u64;

        stop.armed.store(true, Ordering::Relaxed);
        let err = maint.maintain_once(tid, "vec-idx").unwrap_err();
        assert!(
            matches!(err, model::Error::Backend(source) if source.to_string() == "window interrupted")
        );
        for replica in [store, follower] {
            assert_eq!(
                read_manifest(&replica.snapshot()?, tid, index)?.vector_count,
                expected_first_window
            );
        }
        assert!(
            !engine
                .vec_delta_tracker(tid, index)
                .is_clean_empty_at(store.generation()?)
        );
    }
    let dir = cluster._owned_dir.take().unwrap();
    drop(cluster);
    let module = module_path!().split_once("::").unwrap().1;
    let status = std::process::Command::new(std::env::current_exe()?)
        .arg("--exact")
        .arg(format!(
            "{module}::bounded_delta_windows_survive_restart_and_follower_promotion"
        ))
        .env(ROOT, dir.path())
        .status()?;
    assert!(status.success() && dir.path().join("verified").is_file());
    Ok(())
}

#[test]
fn maintenance_defers_higher_keys_appended_between_windows() -> Result<()> {
    use crate::test_support::vec_req;
    use contracts::table::VectorSearchPort;
    const DIM: usize = 1024;
    const TID: TableId = TableId(724);

    fn insert(engine: &TableEngine, i: i64) -> Result<()> {
        put(
            engine,
            TID,
            make_item("row", i, i, "c", "t", None, Some(unit_vec(i as u64, DIM))),
        )
    }

    #[derive(Default)]
    struct AppendOnce(parking_lot::Mutex<std::sync::Weak<TableEngine>>);
    impl KvDurabilityPort for AppendOnce {
        fn after_commit(&self, _: u64, _: u64) -> Result<()> {
            // Disarm before the inserts invoke their own commit callbacks.
            let writer = std::mem::take(&mut *self.0.lock());
            if let Some(engine) = writer.upgrade() {
                let vidx = keys::deterministic_index_id("vec-idx");
                let count = read_manifest(&engine.store.snapshot()?, TID, vidx)?.vector_count;
                assert!((1..40).contains(&count));
                insert(&engine, 40)?;
                insert(&engine, 41)?;
            }
            Ok(())
        }
    }

    let dir = tempfile::tempdir()?;
    let store = Arc::new(Store::new(
        Group::create_image(dir.path().join("append.img"), 32 << 20)?,
        Limits {
            max_transfer_bytes: 128 * 1024,
            ..Limits::default()
        },
    )?);
    let bridge = Arc::new(AppendOnce::default());
    let engine = Arc::new(TableEngine::with_bridge_for_test(
        store.clone(),
        bridge.clone(),
    ));
    engine.create_table(&full_schema(
        TID,
        "append",
        QuantizationKind::Float32,
        DIM as u16,
        1,
    ))?;
    for i in 0..40 {
        insert(&engine, i)?;
    }
    let maint = SpfreshMaintainer::new(&engine);
    let vidx = keys::deterministic_index_id("vec-idx");
    let tracker = engine.vec_delta_tracker(TID, vidx);
    let prefix = keys::vec_delta_index_prefix(TID, vidx)?;
    *bridge.0.lock() = Arc::downgrade(&engine);
    assert_eq!(maint.maintain_once(TID, "vec-idx")?.compacted_vectors, 40);
    assert!(!tracker.is_clean_empty_at(store.generation()?));
    let pending = store.snapshot()?.scan_prefix(&prefix, None, 3)?;
    assert_eq!(pending.entries.len(), 2);
    for (i, (key, _)) in (40..42).zip(&pending.entries) {
        let expected = tkey("row", Some(i));
        assert_eq!(*key, keys::vec_delta_key(TID, vidx, &expected)?);
        let query = vec_req(TID, "vec-idx", unit_vec(i as u64, DIM), 1);
        assert_eq!(engine.vector_query(&query)?.hits[0].key, expected);
    }
    assert_eq!(maint.maintain_once(TID, "vec-idx")?.compacted_vectors, 42);
    assert!(
        store
            .snapshot()?
            .scan_prefix(&prefix, None, 1)?
            .entries
            .is_empty()
    );
    assert!(tracker.is_clean_empty_at(store.generation()?));
    Ok(())
}
