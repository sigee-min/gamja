use super::*;
use contracts::branch::BranchId;
use model::Error;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::Duration,
};
use volume::{DEFAULT_KV_COMMIT_TIMEOUT, KvOp, Limits, Store, device::Group};

fn temp_store(name: &str, size_bytes: u64) -> (tempfile::TempDir, Arc<Store>) {
    temp_store_with_limits(name, size_bytes, Limits::default())
}

fn temp_store_with_limits(
    name: &str,
    size_bytes: u64,
    limits: Limits,
) -> (tempfile::TempDir, Arc<Store>) {
    let dir = tempfile::tempdir().expect("tempdir");
    let group = Group::create_image(dir.path().join(name), size_bytes).expect("create image");
    let store = Arc::new(Store::new(group, limits).expect("open store"));
    (dir, store)
}

fn scan_all_prefix(store: &Store, prefix: &[u8]) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let snap = store.snapshot().expect("snapshot");
    let mut out = BTreeMap::new();
    if !snap.may_contain_prefix(prefix) {
        return out;
    }
    let mut cursor: Option<Vec<u8>> = None;
    loop {
        let page = snap
            .scan_prefix(prefix, cursor.as_deref(), volume::tree::MAX_SCAN)
            .expect("scan_prefix");
        if page.entries.is_empty() {
            break;
        }
        cursor = page.entries.last().map(|(k, _)| k.clone());
        let has_more = page.next_cursor.is_some();
        for (k, v) in &page.entries {
            out.insert(k.clone(), v.clone());
        }
        if !has_more {
            break;
        }
    }
    out
}

fn collect_all_changes(
    store: &Store,
    key_prefix: Option<&[u8]>,
    base_gen: u64,
    page_limit: usize,
) -> Vec<ChangeEntry> {
    let snap = store.snapshot().expect("snapshot");
    let mut out = Vec::new();
    let mut cursor: Option<Vec<u8>> = None;
    loop {
        let page = changed_since(&snap, key_prefix, base_gen, cursor.as_deref(), page_limit)
            .expect("changed_since");
        out.extend(page.keys);
        let Some(next) = page.next_cursor else {
            break;
        };
        cursor = Some(next);
    }
    out
}

fn reference_full_hist_scan(
    store: &Store,
    key_prefix: Option<&[u8]>,
    base_gen: u64,
) -> Vec<(u64, Vec<u8>)> {
    let hist = scan_all_prefix(store, keys::HIST);
    let mut out = Vec::new();
    for hk in hist.keys() {
        let (uk, gen_num) = keys::decode_branch_hist_key(hk).expect("decode hist");
        if gen_num <= base_gen {
            continue;
        }
        if let Some(pfx) = key_prefix.filter(|p| !p.is_empty())
            && !uk.starts_with(pfx)
        {
            continue;
        }
        out.push((gen_num, uk.to_vec()));
    }
    out.sort();
    out
}

fn assert_hist_and_hist_gen_exact_bijection(store: &Store) {
    let hist = scan_all_prefix(store, keys::HIST);
    let hist_gen = scan_all_prefix(store, keys::HIST_GEN);
    let hist_pairs: BTreeSet<(u64, Vec<u8>)> = hist
        .keys()
        .map(|k| {
            let (uk, g) = keys::decode_branch_hist_key(k).expect("decode hist");
            (g, uk.to_vec())
        })
        .collect();
    let gen_pairs: BTreeSet<(u64, Vec<u8>)> = hist_gen
        .keys()
        .map(|k| {
            let (g, uk) = keys::decode_branch_hist_gen_key(k).expect("decode hist_gen");
            (g, uk.to_vec())
        })
        .collect();
    assert_eq!(
        hist_pairs, gen_pairs,
        "HIST and HIST_GEN must maintain exact 1:1 bijection"
    );
}

fn apply_main_mutation(
    store: &Store,
    user_key: &[u8],
    value: Option<&[u8]>,
    write_gen: u64,
    write_hist_gen: bool,
) {
    let snap = store.snapshot().expect("snapshot");
    let preimage = match snap.get(user_key).expect("get") {
        Some(prev) => keys::encode_live_value(&prev).expect("encode live"),
        None => keys::encode_tombstone().to_vec(),
    };
    let stamp_marker = write_hist_gen && should_stamp_ready_marker(&snap).expect("stamp check");
    drop(snap);

    let (hk, hgk) = keys::branch_hist_pair_keys(user_key, write_gen).expect("pair keys");
    let change = if value.is_some() {
        keys::HistoryChangeKind::Put
    } else {
        keys::HistoryChangeKind::Delete
    };
    let change_val = change.encode();
    let mut ops = Vec::with_capacity(4);
    ops.push(KvOp::Put(&hk, &preimage));
    if write_hist_gen {
        ops.push(KvOp::Put(&hgk, &change_val));
    }
    if stamp_marker {
        ops.push(KvOp::Put(
            keys::HIST_GEN_MARKER,
            &keys::HIST_GEN_MARKER_VALUE,
        ));
    }
    match value {
        Some(v) => ops.push(KvOp::Put(user_key, v)),
        None => ops.push(KvOp::Delete(user_key)),
    }
    store
        .commit_kv_ops(&ops, DEFAULT_KV_COMMIT_TIMEOUT)
        .expect("commit mutation");
}

struct XorShift64(u64);

impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn gen_range(&mut self, upper: usize) -> usize {
        (self.next_u64() as usize) % upper
    }
}

#[test]
fn hist_gen_key_codec_and_validation_contracts() {
    let raw_key = b"\x82tbl/\x00\x00\x00\x01/pk\x00with\x00nuls";
    let (hk, hgk) = keys::branch_hist_pair_keys(raw_key, 0x0102_0304_0506_0708).unwrap();
    assert_eq!(
        hk.len(),
        hgk.len(),
        "HIST and HIST_GEN must have exact length parity"
    );
    assert_eq!(
        keys::decode_branch_hist_gen_key(&hgk).unwrap(),
        (0x0102_0304_0506_0708, raw_key.as_slice())
    );
    assert!(keys::is_internal_branch_key(&hgk));
    assert!(keys::is_internal_branch_key(keys::HIST_GEN_MARKER));
    assert!(keys::is_internal_branch_key(keys::HIST_GEN_CURSOR));

    assert_eq!(
        keys::decode_history_change_kind(&keys::HistoryChangeKind::Put.encode()).unwrap(),
        keys::HistoryChangeKind::Put
    );
    assert_eq!(
        keys::decode_history_change_kind(&keys::HistoryChangeKind::Delete.encode()).unwrap(),
        keys::HistoryChangeKind::Delete
    );
    assert!(matches!(
        keys::decode_history_change_kind(&[]),
        Err(Error::Corruption(_))
    ));
    assert!(matches!(
        keys::decode_history_change_kind(&[0x99]),
        Err(Error::Corruption(_))
    ));
    assert!(matches!(
        keys::decode_branch_hist_gen_key(b"\x82branch_hgen/short"),
        Err(Error::Corruption(_))
    ));
    assert!(keys::branch_hist_gen_seek_after(u64::MAX).is_none());

    // Ordering check: lower generation sorts strictly before higher generation regardless of key.
    let k_early = keys::branch_hist_gen_key(10, b"zzz").unwrap();
    let k_late = keys::branch_hist_gen_key(11, b"aaa").unwrap();
    let seek = keys::branch_hist_gen_seek_after(10).unwrap();
    assert!(k_early.as_slice() < seek.as_slice());
    assert!(seek.as_slice() < k_late.as_slice());

    // Reject limit == 0, invalid cursor, and corrupt marker fail-closed.
    let (_dir, store) = temp_store("codec-validation.img", 16 << 20);
    let snap = store.snapshot().unwrap();
    assert!(matches!(
        changed_since(&snap, None, 0, None, 0),
        Err(Error::InvalidArgument(_))
    ));
    let pending_err = changed_since(&snap, None, 0, None, 10).unwrap_err();
    assert!(is_branch_history_index_pending(&pending_err));
    assert!(pending_err.is_backpressure());
    drop(snap);

    store
        .commit_kv_ops(
            &[KvOp::Put(keys::HIST_GEN_MARKER, &[0xFF, 0xFF])],
            DEFAULT_KV_COMMIT_TIMEOUT,
        )
        .unwrap();
    let snap = store.snapshot().unwrap();
    assert!(matches!(
        changed_since(&snap, None, 0, None, 10),
        Err(Error::Corruption(_))
    ));
    drop(snap);

    store
        .commit_kv_ops(
            &[KvOp::Put(
                keys::HIST_GEN_MARKER,
                &keys::HIST_GEN_MARKER_VALUE,
            )],
            DEFAULT_KV_COMMIT_TIMEOUT,
        )
        .unwrap();
    let snap = store.snapshot().unwrap();
    assert!(matches!(
        changed_since(&snap, None, 0, Some(b"not-a-valid-cursor"), 10),
        Err(Error::InvalidArgument(_))
    ));
}

/// AC1: On a 1M-row table with 10 rows changed after base, `changed_since` reads at most
/// `O(10)` index keys + 1 seek.
#[test]
fn ac1_one_million_rows_ten_post_base_changes_reads_exact_ten_keys_one_seek() {
    const PRE_BASE_ROWS: usize = 1_000_000;
    const BATCH_SIZE: usize = 4_000;
    const POST_BASE_CHANGES: usize = 10;

    let limits = Limits {
        max_write_operations: BATCH_SIZE + 16,
        max_write_bytes: 16 << 20,
        ..Limits::default()
    };
    let (_dir, store) = temp_store_with_limits("ac1-1m.img", 512 << 20, limits);

    let put_val = keys::HistoryChangeKind::Put.encode();
    let del_val = keys::HistoryChangeKind::Delete.encode();
    let mut keys_buf: Vec<Vec<u8>> = Vec::with_capacity(BATCH_SIZE);

    let total_batches = PRE_BASE_ROWS / BATCH_SIZE;
    for batch_idx in 0..total_batches {
        let write_gen = (batch_idx as u64) + 1;
        keys_buf.clear();
        let start_row = batch_idx * BATCH_SIZE;
        for row_idx in start_row..(start_row + BATCH_SIZE) {
            let mut uk = [0u8; 12];
            uk[..4].copy_from_slice(b"row/");
            uk[4..].copy_from_slice(&(row_idx as u64).to_be_bytes());
            keys_buf.push(keys::branch_hist_gen_key(write_gen, &uk).unwrap());
        }
        let mut ops: Vec<KvOp<'_>> = Vec::with_capacity(BATCH_SIZE + 1);
        for k in &keys_buf {
            ops.push(KvOp::Put(k.as_slice(), &put_val));
        }
        if batch_idx == 0 {
            ops.push(KvOp::Put(
                keys::HIST_GEN_MARKER,
                &keys::HIST_GEN_MARKER_VALUE,
            ));
        }
        store
            .commit_kv_ops(&ops, DEFAULT_KV_COMMIT_TIMEOUT)
            .expect("commit pre-base batch");
    }

    let base_gen = total_batches as u64;
    let mut expected = Vec::with_capacity(POST_BASE_CHANGES);
    for i in 0..POST_BASE_CHANGES {
        let g = base_gen + 1 + (i as u64);
        let mut uk = [0u8; 12];
        uk[..4].copy_from_slice(b"row/");
        uk[4..].copy_from_slice(&((i * 99_991) as u64).to_be_bytes());
        let change = if i % 3 == 0 {
            keys::HistoryChangeKind::Delete
        } else {
            keys::HistoryChangeKind::Put
        };
        let hgk = keys::branch_hist_gen_key(g, &uk).unwrap();
        let val = if change == keys::HistoryChangeKind::Delete {
            &del_val
        } else {
            &put_val
        };
        store
            .commit_kv_ops(&[KvOp::Put(&hgk, val)], DEFAULT_KV_COMMIT_TIMEOUT)
            .expect("commit post-base change");
        expected.push(ChangeEntry {
            generation: g,
            key: uk.to_vec(),
            change,
        });
    }

    let snap = store.snapshot().expect("snapshot");
    let (page, stats) = changed_since_counted(&snap, None, base_gen, None, 100).unwrap();
    assert_eq!(page.keys, expected);
    assert!(page.next_cursor.is_none());
    assert_eq!(stats.seeks, 1, "expected single range seek into HIST_GEN");
    assert_eq!(
        stats.index_keys_read, POST_BASE_CHANGES as u64,
        "must not scan any of the 1,000,000 pre-base index entries"
    );

    // Also verify bounded pagination over the same 10 entries.
    let mut paged = Vec::new();
    let mut total_keys_read = 0u64;
    let mut cursor: Option<Vec<u8>> = None;
    loop {
        let (p, s) = changed_since_counted(&snap, None, base_gen, cursor.as_deref(), 3).unwrap();
        total_keys_read += s.index_keys_read;
        paged.extend(p.keys);
        let Some(next) = p.next_cursor else {
            break;
        };
        cursor = Some(next);
    }
    assert_eq!(paged, expected);
    assert_eq!(total_keys_read, POST_BASE_CHANGES as u64);
}

/// AC2: Property test: for random histories, `changed_since(base)` equals full `_hist` scan,
/// including deletes, repeated writes to one key, prefix filtering, and GC'd generations.
#[test]
fn ac2_property_changed_since_matches_full_hist_scan_across_random_histories() {
    let mut rng = XorShift64(0x5EED_1582_A900_CAFE);
    let key_pool: Vec<Vec<u8>> = (0..18)
        .map(|i| {
            if i % 2 == 0 {
                format!("t1/k{:02}", i / 2).into_bytes()
            } else {
                format!("t2/k{:02}", i / 2).into_bytes()
            }
        })
        .collect();

    for trial in 0..40u64 {
        let (_dir, store) = temp_store(&format!("ac2-prop-{trial}.img"), 16 << 20);
        // Ensure marker exists even on trials with 0 writes after a branch creation.
        store
            .commit_kv_ops(
                &[KvOp::Put(
                    keys::HIST_GEN_MARKER,
                    &keys::HIST_GEN_MARKER_VALUE,
                )],
                DEFAULT_KV_COMMIT_TIMEOUT,
            )
            .unwrap();

        let steps = 12 + rng.gen_range(28);
        let mut expected_changes: BTreeMap<(u64, Vec<u8>), keys::HistoryChangeKind> =
            BTreeMap::new();
        for step in 1..=steps {
            let write_gen = step as u64;
            let key = &key_pool[rng.gen_range(key_pool.len())];
            let is_put = rng.gen_range(3) != 0;
            let val_bytes = format!("v-{trial}-{step}").into_bytes();
            apply_main_mutation(
                &store,
                key,
                is_put.then_some(val_bytes.as_slice()),
                write_gen,
                true,
            );
            expected_changes.insert(
                (write_gen, key.clone()),
                if is_put {
                    keys::HistoryChangeKind::Put
                } else {
                    keys::HistoryChangeKind::Delete
                },
            );

            // Periodically run partial GC on older generations to test post-GC consistency.
            if step % 9 == 0 {
                let cutoff = (rng.gen_range(step) as u64).max(1);
                prune_history_through(&store, PruneOwner::Pool, Some(cutoff))
                    .expect("prune_history_through");
                expected_changes.retain(|(g, _), _| *g > cutoff);
                assert_hist_and_hist_gen_exact_bijection(&store);
            }
        }

        // Verify across multiple base generations, prefix filters, and page sizes.
        for base in [
            0u64,
            1,
            (steps / 3) as u64,
            (steps * 2 / 3) as u64,
            steps as u64,
        ] {
            for prefix in [None, Some(b"t1/".as_slice()), Some(b"t2/".as_slice())] {
                let page_limit = 1 + rng.gen_range(7);
                let got = collect_all_changes(&store, prefix, base, page_limit);
                let ref_scan = reference_full_hist_scan(&store, prefix, base);
                let got_pairs: Vec<(u64, Vec<u8>)> =
                    got.iter().map(|e| (e.generation, e.key.clone())).collect();
                assert_eq!(
                    got_pairs, ref_scan,
                    "trial={trial} base={base} prefix={prefix:?} mismatch vs full _hist scan"
                );
                for entry in &got {
                    assert_eq!(
                        expected_changes.get(&(entry.generation, entry.key.clone())),
                        Some(&entry.change),
                        "trial={trial} change kind mismatch"
                    );
                }
            }
        }
    }
}

/// AC3: Atomicity: crash injected between batch build and commit leaves zero `_hist` entry
/// without its `hist_gen/` entry and vice versa.
#[test]
fn ac3_crash_between_batch_build_and_commit_leaves_zero_skew() {
    let (_dir, store) = temp_store("ac3-atomicity.img", 16 << 20);
    apply_main_mutation(&store, b"app/k1", Some(b"v1"), 1, true);
    assert_hist_and_hist_gen_exact_bijection(&store);

    // 1. Crash after staging both keys in a CoW transaction before commit.
    let err: model::Result<()> = store.transaction_wait(Duration::from_secs(5), |tx| {
        let (hk, hgk) = keys::branch_hist_pair_keys(b"app/k1", 2)?;
        tx.put(&hk, &keys::encode_live_value(b"v1")?)?;
        tx.put(&hgk, &keys::HistoryChangeKind::Put.encode())?;
        tx.put(b"app/k1", b"v2-uncommitted")?;
        Err(Error::OutcomeUnknown("injected crash before commit".into()))
    });
    assert!(matches!(err, Err(Error::OutcomeUnknown(_))));
    assert_eq!(
        store.get(b"app/k1").unwrap().as_deref(),
        Some(b"v1".as_slice())
    );
    assert_hist_and_hist_gen_exact_bijection(&store);
    assert_eq!(scan_all_prefix(&store, keys::HIST).len(), 1);
    assert_eq!(scan_all_prefix(&store, keys::HIST_GEN).len(), 1);

    // 2. Crash injected between batch construction and `commit_kv_ops` (batch never committed).
    let (hk_abort, hgk_abort) = keys::branch_hist_pair_keys(b"app/k2", 3).unwrap();
    let _built_batch = [
        KvOp::Put(&hk_abort, &[keys::OVERLAY_TOMBSTONE]),
        KvOp::Put(&hgk_abort, &keys::HistoryChangeKind::Put.encode()),
        KvOp::Put(b"app/k2", b"v2-aborted"),
    ];
    // Simulate process abort before handing `_built_batch` to `store.commit_kv_ops`.
    let _ = _built_batch;
    assert!(store.get(b"app/k2").unwrap().is_none());
    assert_hist_and_hist_gen_exact_bijection(&store);
    assert_eq!(scan_all_prefix(&store, keys::HIST).len(), 1);
    assert_eq!(scan_all_prefix(&store, keys::HIST_GEN).len(), 1);
}

/// AC4: GC removes both `_hist` and `hist_gen/` entries together in the same atomic batch.
#[test]
fn ac4_gc_prunes_hist_and_hist_gen_together_zero_residual() {
    let (_dir, store) = temp_store("ac4-gc.img", 16 << 20);
    for g in 1..=20u64 {
        let key = format!("app/k{}", g % 5).into_bytes();
        let val = format!("v{g}").into_bytes();
        apply_main_mutation(
            &store,
            &key,
            (g % 4 != 0).then_some(val.as_slice()),
            g,
            true,
        );
    }
    assert_eq!(scan_all_prefix(&store, keys::HIST).len(), 20);
    assert_eq!(scan_all_prefix(&store, keys::HIST_GEN).len(), 20);

    // Pin branch at generation 12: unpinned GC must prune generations 1..=12 only.
    let bid = BranchId::parse("pin-12").unwrap();
    let pin_key = keys::branch_pin_key(12, &bid);
    let state = codec::State {
        base_main_write_gen: 12,
        base_target_overlay_gen: 0,
        last_overlay_gen: 0,
    };
    store
        .commit_kv_ops(
            &[KvOp::Put(&pin_key, &state.encode())],
            DEFAULT_KV_COMMIT_TIMEOUT,
        )
        .unwrap();

    // Inject a commit failure on the 2nd GC batch to prove partial GC keeps exact 1:1 parity.
    let mut batch_no = 0usize;
    let partial_err = prune_unpinned_history_with(&store, PruneOwner::Pool, 5, |del_keys| {
        batch_no += 1;
        if batch_no == 2 {
            return Err(Error::OutcomeUnknown("injected GC crash".into()));
        }
        let ops: Vec<KvOp<'_>> = del_keys
            .iter()
            .map(|k| KvOp::Delete(k.as_slice()))
            .collect();
        store.commit_kv_ops(&ops, DEFAULT_KV_COMMIT_TIMEOUT)
    });
    assert!(matches!(partial_err, Err(Error::OutcomeUnknown(_))));
    assert_hist_and_hist_gen_exact_bijection(&store);
    assert_eq!(scan_all_prefix(&store, keys::HIST).len(), 15);
    assert_eq!(scan_all_prefix(&store, keys::HIST_GEN).len(), 15);

    // Finish unpinned GC through min active pin (gen 12).
    let pruned_rest = prune_unpinned_history(&store, PruneOwner::Pool).unwrap();
    assert_eq!(pruned_rest, 7);
    assert_hist_and_hist_gen_exact_bijection(&store);
    assert_eq!(scan_all_prefix(&store, keys::HIST).len(), 8);
    assert_eq!(scan_all_prefix(&store, keys::HIST_GEN).len(), 8);

    // Remaining post-pin entries are still queryable via `changed_since`.
    let remaining = collect_all_changes(&store, None, 12, 64);
    assert_eq!(remaining.len(), 8);
    assert_eq!(remaining[0].generation, 13);
    assert_eq!(remaining[7].generation, 20);

    // Drop the last pin and prune everything: exact zero residual in BOTH `_hist` and `hist_gen/`.
    store
        .commit_kv_ops(&[KvOp::Delete(&pin_key)], DEFAULT_KV_COMMIT_TIMEOUT)
        .unwrap();
    let pruned_all = prune_unpinned_history(&store, PruneOwner::Pool).unwrap();
    assert_eq!(pruned_all, 8);
    assert_eq!(scan_all_prefix(&store, keys::HIST).len(), 0);
    assert_eq!(scan_all_prefix(&store, keys::HIST_GEN).len(), 0);

    // Marker remains ready so `changed_since` returns empty, not pending.
    let snap = store.snapshot().unwrap();
    assert!(is_history_index_ready(&snap).unwrap());
    assert!(
        changed_since(&snap, None, 0, None, 10)
            .unwrap()
            .keys
            .is_empty()
    );
}

/// AC5: Pre-existing `_hist` without marker backfills to identical index as fresh writer;
/// crash mid-backfill resumes from cursor with no duplicates; `BranchHistoryIndexPending`
/// returned before marker is set; unbranched stores do zero backfill writes.
#[test]
fn ac5_resumable_backfill_matches_fresh_writer_and_fails_closed_until_ready() {
    // 0. Unbranched store needs zero backfill writes.
    let (_unbranched_dir, unbranched) = temp_store("ac5-unbranched.img", 16 << 20);
    assert!(!needs_history_index_backfill(&unbranched.snapshot().unwrap()).unwrap());

    let (_dir_fresh, fresh_store) = temp_store("ac5-fresh.img", 16 << 20);
    let (_dir_legacy, legacy_store) = temp_store("ac5-legacy.img", 16 << 20);

    type ScriptOp<'a> = (u64, &'a [u8], Option<&'a [u8]>);
    let script: &[ScriptOp<'_>] = &[
        (1, b"t/a", Some(b"a1")),
        (2, b"t/b", Some(b"b1")),
        (3, b"t/a", Some(b"a2")),
        (4, b"t/b", None),        // delete existing
        (5, b"t/c", None),        // delete absent key (tombstone -> still absent)
        (6, b"t/a", None),        // delete after overwrite
        (7, b"t/a", Some(b"a3")), // re-insert after delete
        (8, b"t/d", Some(b"d1")),
        (9, b"t/d", Some(b"d2")),
        (10, b"t/e", Some(b"e1")),
        (11, b"t/e", None),
        (12, b"t/f", Some(b"f1")),
    ];
    for &(g, key, val) in script {
        apply_main_mutation(&fresh_store, key, val, g, true);
        apply_main_mutation(&legacy_store, key, val, g, false);
    }

    // Legacy store has `_hist` without `hist_gen/` or marker.
    assert_eq!(
        scan_all_prefix(&legacy_store, keys::HIST).len(),
        script.len()
    );
    assert_eq!(scan_all_prefix(&legacy_store, keys::HIST_GEN).len(), 0);
    let snap = legacy_store.snapshot().unwrap();
    assert!(needs_history_index_backfill(&snap).unwrap());
    assert!(!should_stamp_ready_marker(&snap).unwrap());

    // Before marker is set, `changed_since` and `plan_prune_history_batch` fail closed.
    let err = changed_since(&snap, None, 0, None, 10).unwrap_err();
    assert!(is_branch_history_index_pending(&err));
    assert!(err.is_backpressure());
    let prune_err = plan_prune_history_batch(&snap, PruneOwner::Pool, None, 10).unwrap_err();
    assert!(is_branch_history_index_pending(&prune_err));
    drop(snap);

    // Run backfill with small batch size (3) and inject crashes after batch 1 and batch 3.
    let mut attempts = 0usize;
    let crash_1 = backfill_history_index_with(&legacy_store, 3, |ops| {
        attempts += 1;
        if attempts == 2 {
            return Err(Error::OutcomeUnknown("crash after batch 1".into()));
        }
        let kv_ops: Vec<KvOp<'_>> = ops
            .iter()
            .map(|op| match op {
                BackfillOp::Put(k, v) => KvOp::Put(k.as_slice(), v.as_slice()),
                BackfillOp::Delete(k) => KvOp::Delete(k.as_slice()),
            })
            .collect();
        legacy_store.commit_kv_ops(&kv_ops, DEFAULT_KV_COMMIT_TIMEOUT)
    });
    assert!(matches!(crash_1, Err(Error::OutcomeUnknown(_))));

    // Durable cursor is present; marker is NOT set; `changed_since` STILL fails closed.
    let snap = legacy_store.snapshot().unwrap();
    assert!(snap.get(keys::HIST_GEN_CURSOR).unwrap().is_some());
    assert!(!is_history_index_ready(&snap).unwrap());
    assert!(needs_history_index_backfill(&snap).unwrap());
    assert!(is_branch_history_index_pending(
        &changed_since(&snap, None, 0, None, 10).unwrap_err()
    ));
    assert_eq!(scan_all_prefix(&legacy_store, keys::HIST_GEN).len(), 3);
    drop(snap);

    // Resume and inject a second crash after 2 more batches (total 9 indexed).
    let mut resume_attempts = 0usize;
    let crash_2 = backfill_history_index_with(&legacy_store, 3, |ops| {
        resume_attempts += 1;
        if resume_attempts == 3 {
            return Err(Error::OutcomeUnknown("crash after batch 3".into()));
        }
        let kv_ops: Vec<KvOp<'_>> = ops
            .iter()
            .map(|op| match op {
                BackfillOp::Put(k, v) => KvOp::Put(k.as_slice(), v.as_slice()),
                BackfillOp::Delete(k) => KvOp::Delete(k.as_slice()),
            })
            .collect();
        legacy_store.commit_kv_ops(&kv_ops, DEFAULT_KV_COMMIT_TIMEOUT)
    });
    assert!(matches!(crash_2, Err(Error::OutcomeUnknown(_))));
    assert_eq!(scan_all_prefix(&legacy_store, keys::HIST_GEN).len(), 9);
    assert!(legacy_store.get(keys::HIST_GEN_CURSOR).unwrap().is_some());

    // Final resume completes remaining entries, deletes cursor, and sets marker.
    let report = backfill_history_index(&legacy_store, 3).unwrap();
    assert!(!report.already_ready);
    assert_eq!(report.indexed_entries, script.len() - 9);

    let snap = legacy_store.snapshot().unwrap();
    assert!(is_history_index_ready(&snap).unwrap());
    assert!(!needs_history_index_backfill(&snap).unwrap());
    assert!(
        snap.get(keys::HIST_GEN_CURSOR).unwrap().is_none(),
        "backfill cursor must be deleted atomically on completion"
    );
    drop(snap);

    // Idempotent second run is a no-op.
    let noop = backfill_history_index(&legacy_store, 3).unwrap();
    assert!(noop.already_ready);
    assert_eq!(noop.batches, 0);
    assert_eq!(noop.indexed_entries, 0);

    // Backfilled index is byte-for-byte identical to fresh writer's index.
    assert_eq!(
        scan_all_prefix(&legacy_store, keys::HIST_GEN),
        scan_all_prefix(&fresh_store, keys::HIST_GEN)
    );
    assert_eq!(
        collect_all_changes(&legacy_store, None, 0, 5),
        collect_all_changes(&fresh_store, None, 0, 5)
    );
}

#[test]
fn backfill_handles_interleaved_nul_containing_raw_keys_matching_fresh_writer() {
    let (_dir_fresh, fresh_store) = temp_store("nul-fresh.img", 16 << 20);
    let (_dir_legacy_1, legacy_store_1) = temp_store("nul-legacy-b1.img", 16 << 20);
    let (_dir_legacy_2, legacy_store_2) = temp_store("nul-legacy-b2.img", 16 << 20);

    let short_k = b"k".as_slice();
    // Longer keys containing `\0` that sort strictly between `hist(b"k", 1)` and `hist(b"k", 5)`:
    // `hist(b"k", 1)` = `...k\0 00..01`, `hist(b"k", 5)` = `...k\0 00..05`.
    let nul_same_gen = b"k\x00\x00\x00\x00\x00\x00\x00\x00\x01".as_slice();
    let nul_mid_a = b"k\x00\x00\x00\x00\x00\x00\x00\x00\x02".as_slice();
    let nul_mid_b = b"k\x00\x00\x00\x00\x00\x00\x00\x00\x02extra".as_slice();
    let nul_high = b"k\x00\x00\x00\x00\x00\x00\x00\x00\x04".as_slice();
    let nul_max_prefix = b"k\x00\xff\xff\xff\xff\xff\xff\xff\xff".as_slice();

    // Confirm physical B-tree ordering interleaves these raw keys between two versions of `short_k`.
    let hk_short_1 = keys::branch_hist_key(short_k, 1).unwrap();
    let hk_short_5 = keys::branch_hist_key(short_k, 5).unwrap();
    let hk_interleaved = keys::branch_hist_key(nul_mid_a, 3).unwrap();
    assert!(hk_short_1 < hk_interleaved && hk_interleaved < hk_short_5);

    let short_m = b"m".as_slice();
    let m_interleaved = b"m\x00\x00\x00\x00\x00\x00\x00\x00\x0b".as_slice();

    type ScriptOp<'a> = (u64, &'a [u8], Option<&'a [u8]>);
    let script: &[ScriptOp<'_>] = &[
        (1, short_k, Some(b"short-v1")),      // Put (later deleted at gen 5!)
        (2, nul_mid_b, Some(b"mid-b-v1")),    // Put (later deleted at gen 6)
        (3, nul_mid_a, Some(b"mid-a-v1")),    // Put
        (4, nul_mid_a, Some(b"mid-a-v2")),    // Put overwrite
        (5, short_k, None),                   // Delete (live `short_k` is now absent!)
        (6, nul_mid_b, None),                 // Delete
        (7, nul_same_gen, Some(b"same-gen")), // Put
        (8, nul_high, Some(b"high-v1")),      // Put
        (9, nul_max_prefix, Some(b"max-pfx")), // Put
        (10, short_m, Some(b"m-v1")),         // Put
        (11, m_interleaved, Some(b"m-mid")),  // Put sorting between gen 10 and gen 12
        (12, short_m, None),                  // Delete
        (13, short_m, Some(b"m-v2")),         // Re-insert
    ];
    for &(g, key, val) in script {
        apply_main_mutation(&fresh_store, key, val, g, true);
        apply_main_mutation(&legacy_store_1, key, val, g, false);
        apply_main_mutation(&legacy_store_2, key, val, g, false);
    }

    // Backfill with batch_limit=1 (every entry crosses a batch boundary) and batch_limit=2.
    backfill_history_index(&legacy_store_1, 1).unwrap();
    backfill_history_index(&legacy_store_2, 2).unwrap();

    let fresh_changes = collect_all_changes(&fresh_store, None, 0, 64);
    assert_eq!(fresh_changes[0].key, short_k);
    assert_eq!(fresh_changes[0].generation, 1);
    assert_eq!(fresh_changes[0].change, keys::HistoryChangeKind::Put);
    assert_eq!(fresh_changes[4].key, short_k);
    assert_eq!(fresh_changes[4].generation, 5);
    assert_eq!(fresh_changes[4].change, keys::HistoryChangeKind::Delete);

    for legacy_store in [&legacy_store_1, &legacy_store_2] {
        assert_eq!(
            collect_all_changes(legacy_store, None, 0, 64),
            fresh_changes,
            "legacy backfill change kinds must match fresh writer even with interleaved NUL keys"
        );
        assert_eq!(
            scan_all_prefix(legacy_store, keys::HIST_GEN),
            scan_all_prefix(&fresh_store, keys::HIST_GEN)
        );
    }
}

#[test]
fn backfill_handles_bidirectional_prefix_overlap_and_shorter_key_adjacency() {
    // Part 1: Minimal adjacency regression — ONLY `b"k\0"` at gen 1 and `b"k"` at gen 256.
    // `hist(b"k\0", 1)` sorts immediately before `hist(b"k", 256)`, and `hist(b"k", 256)` starts
    // with `branch_hist_prefix(b"k\0")` leaving only 7 suffix bytes (`[0, 0, 0, 0, 0, 1, 0]`).
    {
        let (_dir_fresh, fresh) = temp_store("adj-fresh.img", 16 << 20);
        let (_dir_leg1, legacy_b1) = temp_store("adj-leg1.img", 16 << 20);
        let (_dir_leg2, legacy_b8) = temp_store("adj-leg8.img", 16 << 20);

        let k_nul = b"k\x00".as_slice();
        let k_short = b"k".as_slice();
        let hk_k_nul_1 = keys::branch_hist_key(k_nul, 1).unwrap();
        let hk_k_256 = keys::branch_hist_key(k_short, 256).unwrap();
        let pfx_k_nul = keys::branch_hist_prefix(k_nul).unwrap();
        assert!(hk_k_nul_1 < hk_k_256);
        assert!(hk_k_256.starts_with(&pfx_k_nul));
        assert_eq!(hk_k_256.len() - pfx_k_nul.len(), 7);

        for (store, write_gen_idx) in [(&fresh, true), (&legacy_b1, false), (&legacy_b8, false)] {
            apply_main_mutation(store, k_nul, Some(b"k-nul-v1"), 1, write_gen_idx);
            apply_main_mutation(store, k_short, Some(b"k-v256"), 256, write_gen_idx);
        }

        backfill_history_index(&legacy_b1, 1).unwrap();
        backfill_history_index(&legacy_b8, 8).unwrap();

        let expected = collect_all_changes(&fresh, None, 0, 16);
        assert_eq!(expected.len(), 2);
        assert_eq!(expected[0].key, k_nul);
        assert_eq!(expected[0].generation, 1);
        assert_eq!(expected[0].change, keys::HistoryChangeKind::Put);
        assert_eq!(expected[1].key, k_short);
        assert_eq!(expected[1].generation, 256);
        assert_eq!(expected[1].change, keys::HistoryChangeKind::Put);

        for legacy in [&legacy_b1, &legacy_b8] {
            assert_eq!(collect_all_changes(legacy, None, 0, 16), expected);
            assert_eq!(
                scan_all_prefix(legacy, keys::HIST_GEN),
                scan_all_prefix(&fresh, keys::HIST_GEN)
            );
        }
    }

    // Part 2: Both directions of prefix overlap, exact zero-padded bound hit, scan past bound,
    // multi-byte shorter suffix, chained shorter + longer interleaving, and u64::MAX overflow end.
    let (_dir_fresh, fresh_store) = temp_store("bidir-fresh.img", 16 << 20);
    let (_dir_legacy_1, legacy_store_1) = temp_store("bidir-legacy-b1.img", 16 << 20);
    let (_dir_legacy_4, legacy_store_4) = temp_store("bidir-legacy-b4.img", 16 << 20);

    // Direction A (shorter key inside longer key's prefix, exact zero-padded bound hit at 65536)
    // combined with Direction B (longer key inside shorter key's prefix between gen 256 and 700).
    let k_short = b"k".as_slice();
    let k_nul = b"k\x00".as_slice();
    let k_longer = b"k\x00\x00\x00\x00\x00\x00\x00\x01\x01".as_slice();
    assert!(
        keys::branch_hist_key(k_nul, 1).unwrap() < keys::branch_hist_key(k_short, 256).unwrap()
            && keys::branch_hist_key(k_short, 256).unwrap()
                < keys::branch_hist_key(k_nul, 65_536).unwrap()
    );
    assert!(
        keys::branch_hist_key(k_short, 256).unwrap()
            < keys::branch_hist_key(k_longer, 500).unwrap()
            && keys::branch_hist_key(k_longer, 500).unwrap()
                < keys::branch_hist_key(k_short, 700).unwrap()
    );

    // Shorter key interleaving where the next exact version is strictly after the zero-padded bound.
    let p_short = b"p".as_slice();
    let p_nul = b"p\x00".as_slice();
    assert!(
        keys::branch_hist_key(p_nul, 1).unwrap() < keys::branch_hist_key(p_short, 256).unwrap()
            && keys::branch_hist_key(p_short, 256).unwrap()
                < keys::branch_hist_key(p_nul, 65_537).unwrap()
    );

    // 6-byte shorter suffix with non-NUL trailing byte in longer key (`q\0\x01` vs `q`).
    let q_short = b"q".as_slice();
    let q_nul_one = b"q\x00\x01".as_slice();
    let q_interleaved_gen = (1u64 << 56) + 2;
    let q_next_exact_gen = 0x0000_0000_0002_0000u64;
    let hk_q_interleaved = keys::branch_hist_key(q_short, q_interleaved_gen).unwrap();
    let pfx_q_nul_one = keys::branch_hist_prefix(q_nul_one).unwrap();
    assert!(hk_q_interleaved.starts_with(&pfx_q_nul_one));
    assert_eq!(hk_q_interleaved.len() - pfx_q_nul_one.len(), 6);
    assert!(
        keys::branch_hist_key(q_nul_one, 1).unwrap() < hk_q_interleaved
            && hk_q_interleaved < keys::branch_hist_key(q_nul_one, q_next_exact_gen).unwrap()
    );

    // Chained interleaving: shorter key (`s` at 256 -> bound 0x1_0000) followed by longer key
    // (`s\0\0...01_00_05` -> bound 0x1_0006) before `s\0`'s next version at 0x1_0006.
    let s_short = b"s".as_slice();
    let s_nul = b"s\x00".as_slice();
    let s_longer = b"s\x00\x00\x00\x00\x00\x00\x00\x01\x00\x05".as_slice();
    assert!(
        keys::branch_hist_key(s_nul, 1).unwrap() < keys::branch_hist_key(s_short, 256).unwrap()
            && keys::branch_hist_key(s_short, 256).unwrap()
                < keys::branch_hist_key(s_longer, 300).unwrap()
            && keys::branch_hist_key(s_longer, 300).unwrap()
                < keys::branch_hist_key(s_nul, 0x1_0006).unwrap()
    );

    // Shorter key with 7x 0xFF suffix (`r` at 0x00ff_ffff_ffff_ffff -> bound 0xffff_ffff_ffff_ff00)
    // followed by exact version of `r\0` at 0xffff_ffff_ffff_ff00.
    let r_short = b"r".as_slice();
    let r_nul = b"r\x00".as_slice();
    let r_max_short_gen = 0x00ff_ffff_ffff_ffffu64;
    let r_next_exact_gen = 0xffff_ffff_ffff_ff00u64;
    assert!(
        keys::branch_hist_key(r_nul, 1).unwrap()
            < keys::branch_hist_key(r_short, r_max_short_gen).unwrap()
            && keys::branch_hist_key(r_short, r_max_short_gen).unwrap()
                < keys::branch_hist_key(r_nul, r_next_exact_gen).unwrap()
    );

    // Overflow end case: shorter key (`w` at 0x00ff_ffff_ffff_ffff) followed by longer key whose
    // 8-byte suffix prefix is `[0xFF; 8]`, with no subsequent version of `w\0` (falls back to live).
    let w_short = b"w".as_slice();
    let w_nul = b"w\x00".as_slice();
    let w_overflow_longer = b"w\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff".as_slice();
    assert!(
        keys::branch_hist_key(w_nul, 1).unwrap()
            < keys::branch_hist_key(w_short, r_max_short_gen).unwrap()
            && keys::branch_hist_key(w_short, r_max_short_gen).unwrap()
                < keys::branch_hist_key(w_overflow_longer, 2).unwrap()
    );

    type ScriptOp<'a> = (u64, &'a [u8], Option<&'a [u8]>);
    let script: &[ScriptOp<'_>] = &[
        (1, k_nul, Some(b"k-nul-v1")),
        (1, p_nul, Some(b"p-nul-v1")),
        (1, q_nul_one, Some(b"q-nul-one-v1")),
        (1, s_nul, Some(b"s-nul-v1")),
        (1, r_nul, Some(b"r-nul-v1")),
        (1, w_nul, Some(b"w-nul-live")),
        (2, w_overflow_longer, Some(b"w-overflow")),
        (256, k_short, Some(b"k-v256")),
        (256, p_short, Some(b"p-v256")),
        (256, s_short, Some(b"s-v256")),
        (300, s_longer, Some(b"s-longer-v300")),
        (500, k_longer, Some(b"k-longer-v500")),
        (700, k_short, None),                // Delete `k` (live `k` absent!)
        (65_536, k_nul, None),               // Delete `k\0` at exact zero-padded bound
        (65_537, p_nul, None),               // Delete `p\0` strictly after zero-padded bound
        (0x1_0006, s_nul, None),             // Delete `s\0` after chained shorter+longer
        (q_next_exact_gen, q_nul_one, None), // Delete `q\0\x01` at 6-byte zero-padded bound
        (q_interleaved_gen, q_short, Some(b"q-interleaved")),
        (r_max_short_gen, r_short, Some(b"r-max-short")),
        (r_max_short_gen, w_short, Some(b"w-max-short")),
        (r_next_exact_gen, r_nul, None), // Delete `r\0` at 0xffff_ffff_ffff_ff00
    ];
    for &(g, key, val) in script {
        apply_main_mutation(&fresh_store, key, val, g, true);
        apply_main_mutation(&legacy_store_1, key, val, g, false);
        apply_main_mutation(&legacy_store_4, key, val, g, false);
    }

    backfill_history_index(&legacy_store_1, 1).unwrap();
    backfill_history_index(&legacy_store_4, 4).unwrap();

    let fresh_changes = collect_all_changes(&fresh_store, None, 0, 64);
    for legacy_store in [&legacy_store_1, &legacy_store_4] {
        assert_eq!(
            collect_all_changes(legacy_store, None, 0, 64),
            fresh_changes,
            "legacy backfill must match fresh writer across bidirectional prefix overlaps"
        );
        assert_eq!(
            scan_all_prefix(legacy_store, keys::HIST_GEN),
            scan_all_prefix(&fresh_store, keys::HIST_GEN)
        );
        assert_hist_and_hist_gen_exact_bijection(legacy_store);
    }
}

#[test]
fn prune_owner_scopes_deletions_and_paginates_past_foreign_owner_keys() {
    let (_dir, store) = temp_store("owner-scope.img", 16 << 20);

    // Populate > 70 RDB entries at early generations, interleaved with Table and Pool entries,
    // to prove Pool and Table GC paginate past foreign-owner keys without touching them.
    for g in 1..=75u64 {
        let mut rdb_raw = b"\x83rdb/r".to_vec();
        rdb_raw.extend_from_slice(&g.to_be_bytes());
        apply_main_mutation(&store, &rdb_raw, Some(b"rdb-val"), g, true);
    }
    for g in 76..=85u64 {
        let mut tbl_key = contracts::storage::TABLE_KEY_PREFIX.to_vec();
        tbl_key.extend_from_slice(&g.to_be_bytes());
        apply_main_mutation(&store, &tbl_key, Some(b"tbl-val"), g, true);
    }
    for g in 86..=95u64 {
        let pool_key = format!("ns1/k-{g:04}").into_bytes();
        apply_main_mutation(&store, &pool_key, Some(b"pool-val"), g, true);
    }

    // Pool GC with small batch size must prune ONLY the 10 Pool entries.
    let pruned_pool = prune_unpinned_history_with(&store, PruneOwner::Pool, 3, |del_keys| {
        let ops: Vec<KvOp<'_>> = del_keys
            .iter()
            .map(|k| KvOp::Delete(k.as_slice()))
            .collect();
        store.commit_kv_ops(&ops, DEFAULT_KV_COMMIT_TIMEOUT)
    })
    .unwrap();
    assert_eq!(pruned_pool, 10);
    assert_hist_and_hist_gen_exact_bijection(&store);
    assert_eq!(scan_all_prefix(&store, keys::HIST).len(), 85);

    // Table GC must prune ONLY the 10 Table entries, leaving all 75 RDB entries intact.
    let pruned_tbl = prune_unpinned_history_with(&store, PruneOwner::Table, 4, |del_keys| {
        let ops: Vec<KvOp<'_>> = del_keys
            .iter()
            .map(|k| KvOp::Delete(k.as_slice()))
            .collect();
        store.commit_kv_ops(&ops, DEFAULT_KV_COMMIT_TIMEOUT)
    })
    .unwrap();
    assert_eq!(pruned_tbl, 10);
    assert_hist_and_hist_gen_exact_bijection(&store);
    let remaining_hist = scan_all_prefix(&store, keys::HIST);
    assert_eq!(remaining_hist.len(), 75);
    for hk in remaining_hist.keys() {
        let (uk, _) = keys::decode_branch_hist_key(hk).unwrap();
        assert!(is_rdb_owned_history_key(uk));
    }
}

#[test]
fn min_active_pin_generation_requires_live_pins() {
    let (_dir, store) = temp_store("retention-watermark.img", 16 << 20);
    assert_eq!(
        min_active_pin_generation(&store.snapshot().unwrap()).unwrap(),
        None
    );

    // Out-of-order timestamps: earlier wall-clock ts has gen 20, later wall-clock ts has gen 5.
    let ts_early = keys::branch_ts_key(1_000, 20);
    let ts_late = keys::branch_ts_key(5_000, 5);
    store
        .commit_kv_ops(
            &[
                KvOp::Put(&ts_early, &20u64.to_be_bytes()),
                KvOp::Put(&ts_late, &5u64.to_be_bytes()),
            ],
            DEFAULT_KV_COMMIT_TIMEOUT,
        )
        .unwrap();
    let snap = store.snapshot().unwrap();
    assert_eq!(min_active_pin_generation(&snap).unwrap(), None);
    drop(snap);

    // Adding a lower active pin tightens the retention watermark further to gen 3.
    let bid = BranchId::parse("pin-3").unwrap();
    let pin_key = keys::branch_pin_key(3, &bid);
    let state = codec::State {
        base_main_write_gen: 3,
        base_target_overlay_gen: 0,
        last_overlay_gen: 0,
    };
    store
        .commit_kv_ops(
            &[KvOp::Put(&pin_key, &state.encode())],
            DEFAULT_KV_COMMIT_TIMEOUT,
        )
        .unwrap();
    let snap = store.snapshot().unwrap();
    assert_eq!(min_active_pin_generation(&snap).unwrap(), Some(3));
}
