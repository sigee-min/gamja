use std::sync::Arc;
use volume::kv::{Database, Error, TableDefinition};
use volume::{
    Limits, Store,
    device::{FaultAction, FaultInjection, Group},
};

const TABLE: TableDefinition<&str, u64> = TableDefinition::new("table");

fn raw(path: &std::path::Path) -> (Database, Arc<Store>) {
    let store = Arc::new(
        Store::new(
            Group::create_image(path, 64 << 20).unwrap(),
            Limits::default(),
        )
        .unwrap(),
    );
    (Database::raw(store.clone(), b"native").unwrap(), store)
}

fn get_val(db: &Database, key: &str) -> u64 {
    db.begin_read()
        .unwrap()
        .open_table(TABLE)
        .unwrap()
        .get(key)
        .unwrap()
        .unwrap()
        .value()
}

#[test]
fn native_hook_typed_rows_and_staged_writer_publish_in_one_root() {
    let dir = tempfile::tempdir().unwrap();
    let (db, store) = raw(&dir.path().join("volume.img"));
    assert!(Arc::ptr_eq(&db.raw_store(), &store));
    let init = store.generation().unwrap();

    let tx = db.begin_native_write().unwrap();
    {
        let mut t = tx.open_table(TABLE).unwrap();
        t.insert("key", 1).unwrap();
        let old = t.get("key").unwrap().unwrap();
        tx.with_native(|r| {
            r.put(b"\x80pool/blob/v1/example", b"native payload")?;
            assert_eq!(
                r.get(b"\x80pool/blob/v1/example")?.unwrap().as_slice(),
                b"native payload"
            );
            Ok(())
        })
        .unwrap();
        assert_eq!(old.value(), 1);
    }
    let staged = tx.with_native(|r| Ok(r.write_cost())).unwrap();
    let (commit, limit) = tx.native_commit_budget().unwrap();
    assert!(
        commit.operations == staged.operations + 1
            && commit.bytes > staged.bytes
            && commit.fits(limit)
    );
    tx.commit().unwrap();
    assert_eq!(store.generation().unwrap(), init + 1);
    assert_eq!(
        store
            .get(b"\x80pool/blob/v1/example")
            .unwrap()
            .unwrap()
            .as_slice(),
        b"native payload"
    );
    assert_eq!(get_val(&db, "key"), 1);

    // Nested borrow fails without panicking; u128 keys keep numeric order.
    const LARGE: TableDefinition<u128, u64> = TableDefinition::new("large");
    let keys = [0, 1, 1u128 << 63, 1u128 << 64, 1u128 << 127, u128::MAX];
    let tx = db.begin_native_write().unwrap();
    tx.with_native(|_| {
        assert!(matches!(
            tx.with_native(|_| Ok(())),
            Err(Error::ResourceExhausted(_))
        ));
        Ok(())
    })
    .unwrap();
    {
        let mut t = tx.open_table(LARGE).unwrap();
        for k in keys.into_iter().rev() {
            t.insert(k, 1).unwrap();
        }
    }
    tx.commit().unwrap();
    let act: Vec<_> = db
        .begin_read()
        .unwrap()
        .open_table(LARGE)
        .unwrap()
        .iter()
        .unwrap()
        .map(|r| r.unwrap().0.value())
        .collect();
    assert_eq!(act, keys);

    // Staged native writer preserves both namespace registries & read stamp checks.
    let spath = dir.path().join("staged.img");
    let (left, st) = raw(&spath);
    let right = Database::raw(st.clone(), b"another-namespace").unwrap();
    let g0 = st.generation().unwrap();
    let tx = left.begin_native_write().unwrap();
    {
        let mut t = tx.open_table(TABLE).unwrap();
        t.insert("shared", 11).unwrap();
        t.insert("left-only", 13).unwrap();
    }
    let tx = right
        .adopt_native_write(tx.into_staged_native().unwrap())
        .unwrap();
    tx.open_table(TABLE).unwrap().insert("shared", 22).unwrap();
    let tx = left
        .adopt_native_write(tx.into_staged_native().unwrap())
        .unwrap();
    assert_eq!(tx.open_table(TABLE).unwrap().len().unwrap(), 2);
    assert!(
        left.begin_read().unwrap().open_table(TABLE).is_err()
            && right.begin_read().unwrap().open_table(TABLE).is_err()
    );
    tx.into_staged_native().unwrap().commit().unwrap();
    assert_eq!(st.generation().unwrap(), g0 + 1);

    let (rl, rr) = (left.begin_read().unwrap(), right.begin_read().unwrap());
    let (tl, tr) = (rl.open_table(TABLE).unwrap(), rr.open_table(TABLE).unwrap());
    assert_eq!((tl.len().unwrap(), tr.len().unwrap()), (2, 1));
    assert_eq!(
        (
            tl.get("shared").unwrap().unwrap().value(),
            tl.get("left-only").unwrap().unwrap().value()
        ),
        (11, 13)
    );
    assert_eq!(tr.get("shared").unwrap().unwrap().value(), 22);
    assert!(tr.get("left-only").unwrap().is_none());

    let clone = dir.path().join("same-uuid.img");
    std::fs::copy(&spath, &clone).unwrap();
    let other = Arc::new(Store::new(Group::open(&[clone]).unwrap(), Limits::default()).unwrap());
    assert_eq!(other.id(), st.id());
    let mut foreign = other.begin_write().unwrap();
    foreign.put(b"unpublished", b"foreign").unwrap();
    assert!(matches!(
        left.adopt_native_write(foreign),
        Err(Error::InvalidArgument(_))
    ));
    assert_eq!(
        (other.generation().unwrap(), other.activity().transactions),
        (g0 + 1, 0)
    );
    assert!(other.get(b"unpublished").unwrap().is_none());
}

mod durability {
    use super::*;
    #[test]
    fn native_hook_errors_fault_fencing_and_snapshot_isolation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("err.img");
        let (db, st) = raw(&path);
        let tx = db.begin_native_write().unwrap();
        tx.open_table(TABLE).unwrap().insert("key", 1).unwrap();
        tx.commit().unwrap();
        let g = st.generation().unwrap();

        // Participant error and caught panic both poison and roll back.
        let tx = db.begin_native_write().unwrap();
        tx.open_table(TABLE).unwrap().insert("key", 2).unwrap();
        assert!(
            tx.with_native(|r| {
                r.put(b"\x80pool/blob/v1/unpublished", b"no")?;
                Err::<(), _>(Error::Conflict("fail".into()))
            })
            .is_err()
        );
        assert!(
            tx.commit().is_err()
                && st.generation().unwrap() == g
                && st.get(b"\x80pool/blob/v1/unpublished").unwrap().is_none()
        );
        assert_eq!(get_val(&db, "key"), 1);

        let tx = db.begin_native_write().unwrap();
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _: volume::kv::Result<()> = tx.with_native(|r| {
                    r.put(b"\x80pool/blob/v1/panicked", b"no")?;
                    panic!("boom")
                });
            }))
            .is_err()
        );
        assert!(
            tx.commit().is_err()
                && st.generation().unwrap() == g
                && st.get(b"\x80pool/blob/v1/panicked").unwrap().is_none()
        );

        // Ambiguous publication fences writer and resolves on reopen.
        let tx = db.begin_native_write().unwrap();
        tx.open_table(TABLE).unwrap().insert("key", 2).unwrap();
        tx.with_native(|r| {
            r.inject_fault(Some(FaultInjection {
                event: 5,
                action: FaultAction::FailAfter,
            }))
        })
        .unwrap();
        assert!(matches!(tx.commit(), Err(Error::OutcomeUnknown(_))) && st.is_fenced());
        drop((db, st));
        let st = Arc::new(
            Store::new(
                Group::open(std::slice::from_ref(&path)).unwrap(),
                Limits::default(),
            )
            .unwrap(),
        );
        let db = Database::raw(st, b"native").unwrap();
        assert_eq!(get_val(&db, "key"), 2);

        // Supplied/consumed snapshots preserve isolation, reject foreign store, survive drain.
        let spath = dir.path().join("snap.img");
        let (db, st) = raw(&spath);
        let tx = db.begin_write().unwrap();
        tx.open_table(TABLE).unwrap().insert("key", 1).unwrap();
        tx.commit().unwrap();
        let snap = st.snapshot().unwrap();
        let sg = snap.generation();
        let rd = db.begin_read_at(snap).unwrap();
        assert_eq!(st.activity().read_views, 1);
        let tbl = rd.open_table(TABLE).unwrap();
        assert_eq!(tbl.get("key").unwrap().unwrap().value(), 1);
        assert!(matches!(rd.into_snapshot(), Err(Error::Conflict(_))));
        drop(tbl);
        assert_eq!(st.activity().read_views, 0);
        let snap2 = db
            .begin_read_at(st.snapshot().unwrap())
            .unwrap()
            .into_snapshot()
            .unwrap();
        assert_eq!(snap2.generation(), sg);
        drop(snap2);

        let clone = dir.path().join("snap-same-uuid.img");
        std::fs::copy(&spath, &clone).unwrap();
        let other = Store::new(Group::open(&[clone]).unwrap(), Limits::default()).unwrap();
        let foreign = other.snapshot().unwrap();
        assert!(st.id() == other.id() && !foreign.belongs_to(&st));
        assert!(matches!(
            db.begin_read_at(foreign),
            Err(Error::InvalidArgument(_))
        ));
        assert_eq!(other.activity().read_views, 0);

        let src = st.snapshot().unwrap();
        let tx = db.begin_write().unwrap();
        tx.open_table(TABLE).unwrap().insert("key", 2).unwrap();
        tx.commit().unwrap();
        assert!(st.drain(std::time::Duration::from_millis(1)).is_err() && db.begin_read().is_err());
        let srx = Database::read_from_snapshot(src, b"native").unwrap();
        assert_eq!(
            srx.open_table(TABLE)
                .unwrap()
                .get("key")
                .unwrap()
                .unwrap()
                .value(),
            1
        );
        assert!(
            srx.open_table(TableDefinition::<&str, &[u8]>::new("table"))
                .is_err()
        );
    }
}

#[test]
fn begin_write_wal_fastpath_rpo0_recovery_and_physical_cost() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("wal-fastpath.img");
    let (db, store) = raw(&path);

    let gen_before = store.generation().unwrap();

    // Default begin_write rejects native-only hooks cleanly.
    {
        let wal_tx = db.begin_write().unwrap();
        assert!(matches!(
            wal_tx.with_native(|_| Ok(())),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            wal_tx.into_staged_native(),
            Err(Error::InvalidArgument(_))
        ));
    }

    // Commit WAL-backed writes: zero CoW B+Tree flushes.
    let tx = db.begin_write().unwrap();
    tx.open_table(TABLE).unwrap().insert("seed", 10).unwrap();
    tx.commit().unwrap();
    assert_eq!(store.generation().unwrap(), gen_before);

    for i in 0..8u64 {
        let tx = db.begin_write().unwrap();
        tx.open_table(TABLE)
            .unwrap()
            .insert(format!("k-{i}").as_str(), i + 100)
            .unwrap();
        tx.commit().unwrap();
    }
    assert_eq!(store.generation().unwrap(), gen_before);
    drop((db, store));

    // Reopen without ever calling flush_delta_overlay: RPO=0 WAL replay restores all keys.
    let reopened = Arc::new(Store::open(&[path], Limits::default()).unwrap());
    let db = Database::raw(reopened, b"native").unwrap();
    let rd = db.begin_read().unwrap();
    let tbl = rd.open_table(TABLE).unwrap();
    assert_eq!(tbl.len().unwrap(), 9);
    assert_eq!(tbl.get("seed").unwrap().unwrap().value(), 10);
    for i in 0..8u64 {
        assert_eq!(
            tbl.get(format!("k-{i}").as_str()).unwrap().unwrap().value(),
            i + 100
        );
    }
}

#[test]
fn overlay_tx_merges_staged_and_snapshot_for_get_scan_reverse_and_range() {
    use std::collections::BTreeMap;
    use std::ops::Bound;

    const MAP: TableDefinition<u64, u64> = TableDefinition::new("merged-map");
    let dir = tempfile::tempdir().unwrap();
    let (db, store) = raw(&dir.path().join("merged.img"));

    let mut expected = BTreeMap::new();
    {
        let tx = db.begin_write().unwrap();
        let mut tbl = tx.open_table(MAP).unwrap();
        for i in 0..150u64 {
            let k = i * 2 + 10;
            let v = i * 10 + 1;
            tbl.insert(k, v).unwrap();
            expected.insert(k, v);
        }
        drop(tbl);
        tx.commit().unwrap();
    }

    let gen_before = store.generation().unwrap();
    let tx = db.begin_write().unwrap();
    {
        let mut tbl = tx.open_table(MAP).unwrap();
        // Insert before, between, and after existing keys.
        for (k, v) in [(2, 999), (15, 888), (500, 777), (502, 778)] {
            assert!(tbl.insert(k, v).unwrap().is_none());
            expected.insert(k, v);
        }
        // Overwrite snapshot keys.
        for (k, v) in [(10, 4242), (100, 4343), (308, 4444)] {
            let prev = tbl.insert(k, v).unwrap().unwrap().value();
            assert_eq!(prev, expected.insert(k, v).unwrap());
        }
        // Delete > 64 contiguous snapshot keys so SnapshotCursor must advance across full pages.
        for i in 20..90u64 {
            let k = i * 2 + 10;
            let prev = tbl.remove(k).unwrap().unwrap().value();
            assert_eq!(prev, expected.remove(&k).unwrap());
        }
        // Delete a key that was staged in the same transaction.
        assert_eq!(tbl.remove(500).unwrap().unwrap().value(), 777);
        expected.remove(&500);
        // Deleting missing or already-deleted keys returns None.
        assert!(tbl.remove(500).unwrap().is_none());
        assert!(tbl.remove(9999).unwrap().is_none());

        assert_eq!(tbl.len().unwrap(), expected.len() as u64);
        assert_eq!(tbl.get(2).unwrap().unwrap().value(), 999);
        assert_eq!(tbl.get(10).unwrap().unwrap().value(), 4242);
        assert!(tbl.get(20 * 2 + 10).unwrap().is_none());
        assert!(tbl.get(500).unwrap().is_none());

        let fwd: Vec<_> = tbl
            .iter()
            .unwrap()
            .map(|r| {
                let (k, v) = r.unwrap();
                (k.value(), v.value())
            })
            .collect();
        let exp_fwd: Vec<_> = expected.iter().map(|(&k, &v)| (k, v)).collect();
        assert_eq!(fwd, exp_fwd);

        let rev: Vec<_> = tbl
            .iter()
            .unwrap()
            .rev()
            .map(|r| {
                let (k, v) = r.unwrap();
                (k.value(), v.value())
            })
            .collect();
        let exp_rev: Vec<_> = exp_fwd.iter().copied().rev().collect();
        assert_eq!(rev, exp_rev);

        let bounded: Vec<_> = tbl
            .range((Bound::Excluded(10), Bound::Included(250)))
            .unwrap()
            .map(|r| {
                let (k, v) = r.unwrap();
                (k.value(), v.value())
            })
            .collect();
        let exp_bounded: Vec<_> = exp_fwd
            .iter()
            .copied()
            .filter(|(k, _)| *k > 10 && *k <= 250)
            .collect();
        assert_eq!(bounded, exp_bounded);
    }
    tx.commit().unwrap();
    assert_eq!(store.generation().unwrap(), gen_before);

    let rd = db.begin_read().unwrap();
    let tbl = rd.open_table(MAP).unwrap();
    let persisted: Vec<_> = tbl
        .iter()
        .unwrap()
        .map(|r| {
            let (k, v) = r.unwrap();
            (k.value(), v.value())
        })
        .collect();
    let exp: Vec<_> = expected.iter().map(|(&k, &v)| (k, v)).collect();
    assert_eq!(persisted, exp);
}

#[test]
fn raw_manifest_pages_retain_leases_and_cursor_progress_on_both_backends() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(
        Store::new(
            Group::create_image(dir.path().join("manifest-pages.img"), 64 << 20).unwrap(),
            Limits {
                cache_bytes: 0,
                ..Limits::default()
            },
        )
        .unwrap(),
    );
    let db = Database::raw(store.clone(), b"raw-manifest").unwrap();
    let key = |n: u8| [0x80, b'm', n];
    let payload = vec![0xA5; 8 << 10];
    let seed = db.begin_native_write().unwrap();
    seed.with_raw_kv(|raw| {
        for n in 0..34 {
            raw.put(&key(n * 2), &payload)?;
        }
        Ok(())
    })
    .unwrap();
    seed.commit().unwrap();

    for native in [false, true] {
        let tx = if native {
            db.begin_native_write().unwrap()
        } else {
            db.begin_write().unwrap()
        };
        tx.with_raw_kv(|raw| {
            raw.delete(&key(0))?;
            raw.put(&key(4), b"replacement")?;
            raw.put(&key(3), b"inserted")?;
            let baseline = store.budget_stats().used_bytes;
            let mut cursor = Some(vec![0x80, b'm']);
            let mut visited = Vec::new();
            loop {
                let page: volume::Scan = raw.scan_raw(cursor.as_deref(), 16)?;
                let charged = page
                    .entries
                    .iter()
                    .map(|(key, value)| key.capacity() + value.capacity())
                    .sum::<usize>();
                assert!(store.budget_stats().used_bytes >= baseline + charged);
                for (key, value) in &page.entries {
                    assert_eq!(&key[..2], &[0x80, b'm']);
                    match key[2] {
                        3 => assert_eq!(value, b"inserted"),
                        4 => assert_eq!(value, b"replacement"),
                        _ => assert_eq!(value, &payload),
                    }
                    visited.push(key[2]);
                }
                cursor = page.next_cursor.clone();
                if let Some(next) = &cursor {
                    assert_eq!(Some(next), page.entries.last().map(|(key, _)| key));
                }
                drop(page);
                assert_eq!(store.budget_stats().used_bytes, baseline);
                if cursor.is_none() {
                    break;
                }
            }
            assert_eq!(visited, [vec![2, 3], (4..68).step_by(2).collect()].concat());
            Ok(())
        })
        .unwrap();
        // Uncommitted inserts, replacements and deletes do not escape this read traversal.
        drop(tx);
    }
}

#[test]
fn typed_staged_merge_releases_accumulated_page_and_lookahead_on_result_limit_error() {
    use std::ops::Bound;

    const MAP: TableDefinition<u64, &[u8]> = TableDefinition::new("leased-range");
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(
        Store::new(
            Group::create_image(dir.path().join("range-limit.img"), 64 << 20).unwrap(),
            Limits {
                cache_bytes: 0,
                max_result_bytes: 96 << 10,
                ..Limits::default()
            },
        )
        .unwrap(),
    );
    let db = Database::raw(store.clone(), b"typed-range").unwrap();
    let payload = vec![0xB7; 8 << 10];
    let seed = db.begin_native_write().unwrap();
    {
        let mut table = seed.open_table(MAP).unwrap();
        for n in 1..=8 {
            table.insert(n * 2, payload.as_slice()).unwrap();
        }
    }
    seed.commit().unwrap();

    for reverse in [false, true] {
        let tx = db.begin_write().unwrap();
        let mut table = tx.open_table(MAP).unwrap();
        for n in 1..=8 {
            table.insert(n * 2 - 1, payload.as_slice()).unwrap();
        }
        let baseline = store.budget_stats().used_bytes;
        {
            let mut range = table
                .range((Bound::Excluded(0), Bound::Excluded(17)))
                .unwrap();
            let result = if reverse {
                range.next_back()
            } else {
                range.next()
            };
            assert!(matches!(result, Some(Err(Error::ResourceExhausted(_)))));
        }
        assert_eq!(store.budget_stats().used_bytes, baseline);
        drop(table);
        assert!(
            tx.commit().is_err(),
            "failed range must not publish staged keys"
        );
    }
    let rd = db.begin_read().unwrap();
    assert_eq!(rd.open_table(MAP).unwrap().len().unwrap(), 8);
}

#[test]
fn concurrent_multi_namespace_wal_group_commit() {
    let dir = tempfile::tempdir().unwrap();
    let (_seed, store) = raw(&dir.path().join("multi-ns.img"));
    let gen_before = store.generation().unwrap();

    std::thread::scope(|scope| {
        for ns_idx in 0..4usize {
            let store = store.clone();
            scope.spawn(move || {
                let ns = format!("ns-{ns_idx}");
                let db = Database::raw(store, ns.as_bytes()).unwrap();
                for step in 0..8u64 {
                    let tx = db.begin_write().unwrap();
                    tx.open_table(TABLE)
                        .unwrap()
                        .insert(format!("k-{step}").as_str(), step + (ns_idx as u64) * 100)
                        .unwrap();
                    tx.commit().unwrap();
                }
            });
        }
    });

    assert_eq!(store.generation().unwrap(), gen_before);
    for ns_idx in 0..4usize {
        let ns = format!("ns-{ns_idx}");
        let db = Database::raw(store.clone(), ns.as_bytes()).unwrap();
        let rd = db.begin_read().unwrap();
        let tbl = rd.open_table(TABLE).unwrap();
        assert_eq!(tbl.len().unwrap(), 8);
        for step in 0..8u64 {
            assert_eq!(
                tbl.get(format!("k-{step}").as_str())
                    .unwrap()
                    .unwrap()
                    .value(),
                step + (ns_idx as u64) * 100
            );
        }
    }
}

fn run_concurrent_overlay_vs_adopted_cow_phase(
    store: &Arc<Store>,
    db: &Database,
    phase: &str,
    iters: usize,
) {
    let barrier = std::sync::Barrier::new(3);
    let wait = std::time::Duration::from_secs(10);

    std::thread::scope(|scope| {
        scope.spawn(|| {
            barrier.wait();
            for i in 0..iters {
                let tx = db.begin_write().unwrap();
                {
                    let mut tbl = tx.open_table(TABLE).unwrap();
                    tbl.insert(format!("{phase}-wal-{i}").as_str(), i as u64)
                        .unwrap();
                    if i >= 2 && i % 3 == 0 {
                        let del_idx = i - 2;
                        let removed = tbl
                            .remove(format!("{phase}-wal-{del_idx}").as_str())
                            .unwrap();
                        assert!(removed.is_some());
                    }
                }
                tx.commit().unwrap();
            }
        });

        scope.spawn(|| {
            barrier.wait();
            for i in 0..iters {
                let raw = store.begin_write_wait(wait).unwrap();
                let tx = db.adopt_native_write(raw).unwrap();
                {
                    let mut tbl = tx.open_table(TABLE).unwrap();
                    tbl.insert(format!("{phase}-cow-{i}").as_str(), (i as u64) + 10_000)
                        .unwrap();
                    if i >= 2 && i % 3 == 0 {
                        let del_idx = i - 2;
                        let removed = tbl
                            .remove(format!("{phase}-cow-{del_idx}").as_str())
                            .unwrap();
                        assert!(removed.is_some());
                    }
                }
                tx.commit().unwrap();
            }
        });

        scope.spawn(|| {
            barrier.wait();
            for i in 0..(iters / 2) {
                let mut bg_key = b"\x80bg/".to_vec();
                bg_key.extend_from_slice(format!("{phase}/{i:04}").as_bytes());
                store
                    .commit_kv_ops(&[volume::KvOp::Put(&bg_key, &[0xAB; 256])], wait)
                    .unwrap();
                if i % 7 == 0 {
                    store.flush_delta_overlay().unwrap();
                }
            }
        });
    });

    let mut expected = std::collections::BTreeMap::new();
    for i in 0..iters {
        expected.insert(format!("{phase}-wal-{i}"), i as u64);
        expected.insert(format!("{phase}-cow-{i}"), (i as u64) + 10_000);
        if i >= 2 && i % 3 == 0 {
            let del_idx = i - 2;
            expected.remove(&format!("{phase}-wal-{del_idx}"));
            expected.remove(&format!("{phase}-cow-{del_idx}"));
        }
    }

    let rd = db.begin_read().unwrap();
    let tbl = rd.open_table(TABLE).unwrap();
    assert_eq!(tbl.len().unwrap(), expected.len() as u64);
    for (k, v) in &expected {
        assert_eq!(tbl.get(k.as_str()).unwrap().unwrap().value(), *v);
    }
    drop(tbl);
    drop(rd);

    // Delete every remaining row via WAL `begin_write()` to verify zero row-count underflow.
    let tx = db.begin_write().unwrap();
    {
        let mut tbl = tx.open_table(TABLE).unwrap();
        for k in expected.keys() {
            assert!(tbl.remove(k.as_str()).unwrap().is_some());
        }
        assert_eq!(tbl.len().unwrap(), 0);
    }
    tx.commit().unwrap();
    assert_eq!(
        db.begin_read()
            .unwrap()
            .open_table(TABLE)
            .unwrap()
            .len()
            .unwrap(),
        0
    );
}

#[test]
fn concurrent_overlay_begin_write_and_adopted_native_write_serialize_row_counts() {
    let dir = tempfile::tempdir().unwrap();
    let (db, store) = raw(&dir.path().join("serialize-row-counts.img"));
    // Trigger frequent bg_flush and hard-threshold flushes during concurrent WAL + CoW writes.
    store.set_overlay_flush_threshold_bytes(4 * 1024).unwrap();

    // Seed table registry once so both threads immediately contend on row count updates.
    {
        let tx = db.begin_write().unwrap();
        let _ = tx.open_table(TABLE).unwrap();
        tx.commit().unwrap();
    }

    run_concurrent_overlay_vs_adopted_cow_phase(&store, &db, "p1", 120);

    // Fair CommitQueue is unconditionally enabled on every Store, exercising queued CoW + FlushWriter exclusion.
    assert!(store.commit_queue_stats().enabled);
    run_concurrent_overlay_vs_adopted_cow_phase(&store, &db, "p2", 60);
}
