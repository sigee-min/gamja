use crate::support::{create_store, drain_forward, open_store};
use model::{KvCommitDeadline, OperationId};
use std::{
    collections::BTreeMap,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering::Relaxed},
        mpsc,
    },
    thread,
    time::Duration,
};
use volume::{
    CommitGuard, CommitGuards, DEFAULT_KV_COMMIT_TIMEOUT, Error, KvGuard, KvOp, KvWrite, Limits,
    PAGE_BYTES, Store,
    device::{FaultAction, FaultInjection, Group},
};

const CAPACITY: u64 = 32 * 1024 * 1024;
fn create(path: &Path, limits: Limits) -> Store {
    create_store(path, CAPACITY, limits)
}
fn bytes(store: &Store, key: &[u8]) -> Option<Vec<u8>> {
    store.get(key).unwrap().map(|v| v.to_vec())
}

#[test]
fn commits_isolation_aborts_payload_scans_and_prefix_delta() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("image");
    let store = create(&path, Limits::default());
    store
        .transaction(|tx| {
            tx.put(b"key", b"old")?;
            tx.put(b"other", b"before")
        })
        .unwrap();
    let old = store.snapshot().unwrap();
    let generation = old.generation();
    let mut tx = store.begin_write().unwrap();
    tx.put(b"payload", b"raw payload").unwrap();
    assert_eq!(
        tx.get(b"payload").unwrap().unwrap().as_slice(),
        b"raw payload"
    );
    assert!(old.get(b"payload").unwrap().is_none());
    tx.put(b"key", b"new").unwrap();
    tx.put(b"other", b"after").unwrap();
    assert_eq!(old.get(b"key").unwrap().unwrap().as_slice(), b"old");
    assert_eq!(tx.get(b"key").unwrap().unwrap().as_slice(), b"new");

    let (send, receive) = mpsc::channel();
    let reader = store.clone();
    let worker = thread::spawn(move || send.send(reader.snapshot()).unwrap());
    let read_during_write = receive.recv_timeout(Duration::from_secs(2));
    assert_eq!(tx.commit().unwrap(), generation + 1);
    worker.join().unwrap();
    let during = read_during_write
        .expect("snapshot blocked on writer")
        .unwrap();
    assert_eq!(
        (
            during.generation(),
            during.get(b"key").unwrap().unwrap().as_slice(),
            bytes(&store, b"key").unwrap().as_slice()
        ),
        (generation, b"old".as_slice(), b"new".as_slice())
    );
    let checkpoint = store.checkpoint().unwrap();
    assert_eq!(store.snapshot().unwrap().generation(), checkpoint);

    let (root, gen_before) = (store.root().unwrap(), store.generation().unwrap());
    let abandoned = {
        let mut tx = store.begin_write().unwrap();
        tx.put(b"unstable", b"wrong").unwrap();
        assert_eq!(tx.get(b"unstable").unwrap().unwrap().as_slice(), b"wrong");
        tx.root()
    };
    assert_eq!(
        (
            store.root().unwrap(),
            store.generation().unwrap(),
            bytes(&store, b"unstable")
        ),
        (root, gen_before, None)
    );
    let reused = store
        .transaction(|tx| {
            tx.put(b"unstable", b"right")?;
            Ok(tx.root())
        })
        .unwrap();
    assert_eq!(
        (abandoned, bytes(&store, b"unstable").unwrap()),
        (reused, b"right".to_vec())
    );
    assert!(matches!(
        store.transaction::<()>(|tx| {
            tx.put(b"no", b"publish")?;
            Err(Error::InvalidArgument("injected abort".into()))
        }),
        Err(Error::InvalidArgument(_))
    ));
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = store.transaction::<()>(|tx| {
                tx.put(b"no", b"unacked")?;
                panic!("injected callback panic")
            });
        }))
        .is_err()
    );
    assert!(!store.is_fenced() && bytes(&store, b"no").is_none());
    drop((old, during, store));

    let reopened = open_store(&path, Limits::default());
    assert_eq!(bytes(&reopened, b"payload").unwrap(), b"raw payload");

    let delta_store = create(&dir.path().join("delta"), Limits::default());
    delta_store
        .transaction(|tx| {
            tx.put(b"block", b"old header")?;
            tx.put(b"block/a", &[42; PAGE_BYTES])?;
            tx.put(b"block/b", &[7; PAGE_BYTES])?;
            tx.put(b"block/c", &[8; PAGE_BYTES])?;
            tx.put(b"other", &[9; PAGE_BYTES])
        })
        .unwrap();
    let baseline = delta_store.snapshot().unwrap();
    delta_store.checkpoint().unwrap();
    delta_store
        .transaction(|tx| {
            tx.put(b"block", b"new header")?;
            tx.put(b"block/b", &[11; PAGE_BYTES])?;
            tx.delete(b"block/c")?;
            tx.put(b"block/d", &[12; PAGE_BYTES])?;
            tx.delete(b"other")
        })
        .unwrap();
    let next = delta_store.snapshot().unwrap();
    let mut changed = Vec::new();
    next.visit_prefix_changes(&baseline, b"block", |key, value| {
        changed.push((key.to_vec(), value.map(<[u8]>::to_vec)));
        Ok(())
    })
    .unwrap();
    assert_eq!(
        changed,
        [
            (b"block/b".to_vec(), Some(vec![11; PAGE_BYTES])),
            (b"block/c".to_vec(), None),
            (b"block/d".to_vec(), Some(vec![12; PAGE_BYTES]))
        ]
    );
    assert!(
        baseline
            .visit_prefix_changes(&next, b"block", |_, _| Ok(()))
            .is_err()
    );
    let foreign = create(&dir.path().join("foreign"), Limits::default());
    assert!(
        next.visit_prefix_changes(&foreign.snapshot().unwrap(), b"block", |_, _| Ok(()))
            .is_err()
    );
    let mem = || delta_store.budget_stats().used_bytes;
    let (bu, bv) = (mem(), delta_store.activity().read_views);
    let snap = delta_store.snapshot().unwrap();
    let view = mem() - bu;
    let exp = snap.scan_prefix(b"block/", None, 128).unwrap();
    let exp = exp.entries.clone();
    let mut cur = volume::PrefixPageCursor::new(snap, b"block/").unwrap();
    delta_store.put_kv(b"block/z", b"later").unwrap();
    let su = mem();
    let (mut got, mut hits) = (Vec::new(), 0usize);
    let mut f = |_: &_, k: &[u8], v: &[u8]| {
        hits += 1;
        if hits == 1 || hits == 4 {
            return Err(Error::InvalidArgument("x".into()));
        }
        got.push((k.to_vec(), v.to_vec()));
        Ok(())
    };
    assert!(view > 0 && delta_store.activity().read_views == bv + 1);
    assert!(cur.visit_page(None, 1, &mut f).is_err() && mem() == su);
    let (cnt, a) = cur.visit_page(None, 1, &mut f).unwrap();
    assert!(cnt == 1 && a.is_some() && mem() > su);
    assert!(cur.visit_page(a.as_deref(), 2, &mut f).is_err() && mem() == su);
    assert!(cur.visit_page(a.as_deref(), 2, &mut f).unwrap() == (2, None));
    let eof = cur.visit_page(Some(&got[3].0), 2, |_, _, _| Ok(()));
    assert!(got[..2] == exp[..2] && got[2..] == exp[1..] && mem() == su);
    drop(cur);
    let v = delta_store.activity().read_views;
    assert!(eof.unwrap() == (0, None) && mem() == su - view && v == bv);

    let scan_store = create(&dir.path().join("scan"), Limits::default());
    scan_store
        .transaction(|tx| {
            for index in 0..150u16 {
                let value = [index as u8; 1000];
                tx.put(
                    &index.to_be_bytes(),
                    &value[..if index % 2 == 0 { 16 } else { value.len() }],
                )?;
            }
            Ok(())
        })
        .unwrap();
    let available = scan_store.limits().memory_bytes - scan_store.budget_stats().used_bytes;
    let _pressure = scan_store.reserve_memory(available - 800 * 1024).unwrap();
    let (mut seen, mut cursor) = (Vec::new(), None);
    loop {
        let page = scan_store.scan(cursor.as_deref(), 7).unwrap();
        assert!(page.entries.len() <= 7);
        seen.extend(
            page.entries
                .iter()
                .map(|(k, _)| u16::from_be_bytes(k.as_slice().try_into().unwrap())),
        );
        cursor = page.next_cursor.clone();
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(seen, (0..150).collect::<Vec<_>>());
    let rev = scan_store
        .scan_reverse(Some(&80u16.to_be_bytes()), 5)
        .unwrap();
    assert_eq!(
        rev.entries
            .iter()
            .map(|(k, _)| u16::from_be_bytes(k.as_slice().try_into().unwrap()))
            .collect::<Vec<_>>(),
        vec![79, 78, 77, 76, 75]
    );
    drop(rev);
    let snapshot = scan_store.snapshot().unwrap();
    let before_cursor = scan_store.budget_stats().used_bytes;
    let mut export = snapshot.export(None).unwrap();
    assert!(scan_store.budget_stats().used_bytes - before_cursor <= 512 * 1024);
    let mut count = 0;
    while let Some(row) = export.next_row().unwrap() {
        assert_eq!(row.key(), &(count as u16).to_be_bytes());
        assert_eq!(
            row.value(),
            &[count as u8; 1000][..if count % 2 == 0 { 16 } else { 1000 }]
        );
        count += 1;
    }
    assert_eq!(count, 150);
    assert!(scan_store.scan(None, 0).is_err() && scan_store.scan(None, 129).is_err());
    // An approved write is not refused for claimed pages. Relies on this put claiming one.
    let full = create(&dir.path().join("claims"), Limits::default());
    let mut rest = full.reserve_pages(0).unwrap();
    while rest.grow(1).is_ok() {}
    let (put, wait) = ([KvOp::Put(b"late", b"row")], DEFAULT_KV_COMMIT_TIMEOUT);
    assert!(full.commit_kv_ops(&put, wait).is_err());
    assert!(full.commit_approved_kv_ops(&[], &put, wait).unwrap());
    let cow = full.approved_cow_transaction_wait(wait, |tx| tx.put(b"big", &[1; 1 << 16]));
    cow.unwrap();
}

#[test]
fn memory_budget_batch_limits_and_retained_views_are_enforced() {
    let dir = tempfile::tempdir().unwrap();
    {
        let limits = Limits {
            cache_bytes: 0,
            ..Limits::default()
        };
        let store = create(&dir.path().join("point"), limits.clone());
        let (key, value) = (
            vec![0x31; volume::tree::MAX_KEY_BYTES],
            vec![0x42; volume::tree::MAX_VALUE_BYTES],
        );
        store
            .transaction(|tx| {
                tx.put(&key, &value)?;
                tx.put(b"small", b"value")?;
                tx.put(b"large", &vec![7; 65536])
            })
            .unwrap();
        let held = store
            .reserve_memory(limits.memory_bytes - store.budget_stats().used_bytes - (256 << 10))
            .unwrap();
        assert_eq!(store.get(&key).unwrap().unwrap().as_ref(), value);
        let mut missing = key.clone();
        missing[0] += 1;
        assert!(store.get(&missing).unwrap().is_none());
        drop(held);

        let held = store
            .reserve_memory(limits.memory_bytes - store.budget_stats().used_bytes - (80 << 10))
            .unwrap();
        assert_eq!(store.get(b"small").unwrap().unwrap().as_ref(), b"value");
        assert!(matches!(
            store.get(b"large"),
            Err(Error::ResourceExhausted(_))
        ));
        drop(held);
        assert_eq!(store.get(b"large").unwrap().unwrap().len(), 65536);

        let baseline = store.budget_stats().used_bytes;
        let mut work = store.reserve_memory(1024 * 1024).unwrap();
        let retained_key = store.retain_bytes(b"range-bound").unwrap();
        assert!(store.budget_stats().used_bytes >= baseline + 1024 * 1024 + retained_key.len());
        work.resize(32).unwrap();
        drop((work, retained_key));
        let snap = store.snapshot().unwrap();
        let snap_key = snap.retain_bytes(b"snapshot cursor").unwrap();
        assert_eq!(snap_key.as_slice(), b"snapshot cursor");
        drop((snap_key, snap));
        let tx = store.begin_write().unwrap();
        let tx_key = tx.retain_bytes(b"writer key").unwrap();
        assert_eq!(tx_key.as_slice(), b"writer key");
        drop((tx_key, tx));
        assert_eq!(store.budget_stats().used_bytes, baseline);
    }
    {
        let store = create(
            &dir.path().join("ops"),
            Limits {
                max_write_operations: 1,
                ..Default::default()
            },
        );
        let mut tx = store.begin_write().unwrap();
        tx.put(b"one", b"value").unwrap();
        assert!(matches!(
            tx.put(b"two", b"value"),
            Err(Error::ResourceExhausted(_))
        ));
        assert!(matches!(tx.commit(), Err(Error::Conflict(_))));
        assert_eq!(bytes(&store, b"one"), None);

        let store = create(
            &dir.path().join("pages"),
            Limits {
                max_write_bytes: PAGE_BYTES,
                ..Default::default()
            },
        );
        let mut tx = store.begin_write().unwrap();
        tx.put(b"one", b"a").unwrap();
        tx.put(b"two", b"b").unwrap();
        tx.commit().unwrap();
        let mut tx = store.begin_write().unwrap();
        tx.put(b"three", &vec![7; 3500]).unwrap();
        assert!(matches!(tx.commit(), Err(Error::ResourceExhausted(_))));
        assert!(!store.is_fenced());
    }

    let limits = Limits {
        memory_bytes: 3 * 1024 * 1024,
        cache_bytes: 0,
        max_result_bytes: 1024 * 1024,
        max_read_views: 2,
        ..Default::default()
    };
    let store = create(&dir.path().join("views"), limits.clone());
    store
        .transaction(|tx| tx.put(b"large", &vec![3u8; 65536]))
        .unwrap();
    let (first, second) = (store.snapshot().unwrap(), store.snapshot().unwrap());
    assert!(matches!(store.snapshot(), Err(Error::ResourceExhausted(_))));
    drop((first, second));
    let baseline = store.budget_stats().used_bytes;
    let mut values = Vec::new();
    loop {
        match store.get(b"large") {
            Ok(Some(v)) => values.push(v),
            Err(Error::ResourceExhausted(_)) => break,
            other => panic!("unexpected lookup {other:?}"),
        }
    }
    assert!(!values.is_empty() && store.budget_stats().peak_bytes <= limits.memory_bytes);
    drop(values);
    assert_eq!(store.budget_stats().used_bytes, baseline);
}

#[test]
fn ambiguous_commit_fences_and_transaction_wait_errors_or_panics_roll_back() {
    let dir = tempfile::tempdir().unwrap();
    {
        let path = dir.path().join("wait-errors");
        let limits = Limits {
            cache_bytes: 0,
            max_write_waiters: 1,
            ..Limits::default()
        };
        let store = create(&path, limits.clone());
        store
            .transaction(|tx| tx.put(b"stable", b"before"))
            .unwrap();
        let (baseline, root, generation) = (
            store.budget_stats().used_bytes,
            store.root().unwrap(),
            store.generation().unwrap(),
        );

        let held = store.begin_write().unwrap();
        let called = std::cell::Cell::new(false);
        assert!(matches!(
            store.transaction_wait(Duration::from_millis(20), |tx| {
                called.set(true);
                tx.put(b"timed out", b"no")
            }),
            Err(Error::ResourceExhausted(_))
        ));
        assert!(!called.get());
        drop(held);
        assert_eq!(store.budget_stats().used_bytes, baseline);

        assert!(matches!(
            store.transaction_wait::<()>(Duration::from_secs(1), |tx| {
                tx.put(b"stable", b"unacked")?;
                Err(Error::InvalidArgument("injected".into()))
            }),
            Err(Error::InvalidArgument(ref m)) if m == "injected"
        ));

        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _ = store.transaction_wait::<()>(Duration::from_secs(1), |tx| {
                    tx.put(b"stable", b"unacked")?;
                    panic!("injected waiting callback panic")
                });
            }))
            .is_err()
        );
        assert!(!store.is_fenced());
        assert_eq!(
            (
                store.root().unwrap(),
                store.generation().unwrap(),
                store.budget_stats().used_bytes
            ),
            (root, generation, baseline)
        );
        store
            .transaction_wait(Duration::ZERO, |tx| tx.put(b"after", b"usable"))
            .unwrap();
        drop(store);
        let reopened = open_store(&path, limits);
        assert_eq!(
            (
                bytes(&reopened, b"stable").unwrap(),
                bytes(&reopened, b"after").unwrap()
            ),
            (b"before".to_vec(), b"usable".to_vec())
        );
    }

    let path = dir.path().join("ambiguous");
    let store = create(&path, Limits::default());
    store
        .transaction(|tx| {
            tx.put(b"a", b"old")?;
            tx.put(b"b", b"old")
        })
        .unwrap();
    let snapshot = store.snapshot().unwrap();
    let mut tx = store.begin_write().unwrap();
    tx.put(b"a", b"new").unwrap();
    tx.put(b"b", b"new").unwrap();
    tx.inject_fault(Some(FaultInjection {
        event: 4,
        action: FaultAction::FailAfter,
    }))
    .unwrap();
    assert!(matches!(tx.commit(), Err(Error::OutcomeUnknown(_))) && store.is_fenced());
    assert!(
        matches!(store.begin_write(), Err(Error::OutcomeUnknown(_)))
            && matches!(store.snapshot(), Err(Error::OutcomeUnknown(_)))
    );
    assert_eq!(snapshot.get(b"a").unwrap().unwrap().as_slice(), b"old");
    drop((snapshot, store));
    let reopened = open_store(&path, Limits::default());
    let (a, b) = (
        bytes(&reopened, b"a").unwrap(),
        bytes(&reopened, b"b").unwrap(),
    );
    assert!(a == b && (a == b"old" || a == b"new"));
}

#[cfg(unix)]
#[test]
fn corrupted_chosen_tree_root_is_rejected_instead_of_falling_back() {
    use std::os::unix::fs::FileExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("image");
    let store = create(&path, Limits::default());
    store.transaction(|tx| tx.put(b"key", b"old")).unwrap();
    store.transaction(|tx| tx.put(b"key", b"new")).unwrap();
    let root = store.root().unwrap().unwrap();
    let btree_base = store.block_container().btree_window().0;
    drop(store);
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    let offset = btree_base
        + volume::format::DATA_START
        + root.segment * volume::SEGMENT_BYTES
        + root.offset as u64
        + 100;
    let mut byte = [0u8; 1];
    file.read_exact_at(&mut byte, offset).unwrap();
    byte[0] ^= 0x80;
    file.write_all_at(&byte, offset).unwrap();
    file.sync_all().unwrap();
    drop(file);
    let group = Group::open(&[path]).expect("superblocks and witnesses remain intact");
    assert_eq!(group.root(), Some(root));
    assert!(matches!(
        Store::new(group, Limits::default()),
        Err(Error::Corruption(_))
    ));
}

#[test]
fn delta_overlay_soft_watermark_distributed_flush_and_crash_recovery() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("overlay-soft-watermark-recovery.img");
    let limits = Limits::for_memory_budget(4 * 1024 * 1024).unwrap();
    let store = create(&path, limits.clone());
    store.set_overlay_flush_threshold_bytes(32 * 1024).unwrap();
    assert_eq!(store.overlay_soft_watermark_bytes(), 24 * 1024);

    let mut model: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    store
        .transaction(|tx| {
            for i in 0u32..8 {
                let (k, v) = (
                    format!("swr/{i:04}").into_bytes(),
                    format!("base-{i:04}").into_bytes(),
                );
                tx.put(&k, &v)?;
                model.insert(k, v);
            }
            Ok(())
        })
        .unwrap();
    let (baseline, gen0, payload) = (
        store.budget_stats(),
        store.generation().unwrap(),
        vec![0x5Eu8; 2048],
    );
    let baseline_general = baseline.used_bytes - baseline.cache_bytes;
    for i in 0u32..12 {
        let k = format!("swr/{i:04}").into_bytes();
        store.put_kv(&k, &payload).unwrap();
        model.insert(k, payload.clone());
    }
    // Soft watermark triggers non-blocking background flush; wait for it to advance generation.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while store.overlay_pending_ops() > 0 {
        assert!(
            std::time::Instant::now() < deadline,
            "background flusher timed out draining soft-watermark writes"
        );
        thread::yield_now();
    }
    assert!(store.generation().unwrap() > gen0 && store.overlay_pending_bytes() == 0);

    store
        .commit_kv_ops(
            &[
                KvOp::Put(b"swr/0000", b"post-prefix-overwrite"),
                KvOp::Delete(b"swr/0001"),
                KvOp::Put(b"swr/0099", b"tail-new"),
            ],
            DEFAULT_KV_COMMIT_TIMEOUT,
        )
        .unwrap();
    model.insert(b"swr/0000".to_vec(), b"post-prefix-overwrite".to_vec());
    model.remove(b"swr/0001".as_slice());
    model.insert(b"swr/0099".to_vec(), b"tail-new".to_vec());
    let mid = store.budget_stats();
    // Beside the pending entries, the count of what they can add to the tree is held.
    assert!(mid.used_bytes - mid.cache_bytes - baseline_general > store.overlay_pending_bytes());
    drop(store);

    let reopened = open_store(&path, limits.clone());
    let expected: Vec<(Vec<u8>, Vec<u8>)> =
        model.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    assert_eq!(drain_forward(&reopened.snapshot().unwrap()), expected);
    assert!(reopened.overlay_pending_ops() > 0);
    reopened.flush_delta_overlay().unwrap();
    let after_drain = reopened.budget_stats();
    assert_eq!(
        (
            reopened.overlay_pending_bytes(),
            after_drain.used_bytes - after_drain.cache_bytes
        ),
        (0, baseline_general)
    );

    reopened
        .put_kv(b"swr/epoch2", b"survives-second-crash")
        .unwrap();
    model.insert(b"swr/epoch2".to_vec(), b"survives-second-crash".to_vec());
    drop(reopened);

    let reopened2 = open_store(&path, limits);
    assert_eq!(
        drain_forward(&reopened2.snapshot().unwrap()),
        model.into_iter().collect::<Vec<_>>()
    );
}

mod scale {
    use super::*;
    #[test]
    fn delta_overlay_bg_flush_drop_join_and_rpo0_recovery() {
        sustained_flush_recovery(1_200, 16 * 1024);
    }

    #[test]
    #[ignore = "heavy: real-fsync WAL soak"]
    fn delta_overlay_sustained_20k_ops_bg_flush_drop_join_and_rpo0_recovery() {
        sustained_flush_recovery(20_000, 256 * 1024);
    }
}

#[test]
fn a_filling_store_flushes_every_accepted_write_and_empties() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("filling.img");
    let store = create(&path, Limits::default());
    store.set_overlay_flush_threshold_bytes(64 << 20).unwrap();
    let key = |n: u32| format!("{n:08}/").into_bytes();
    let write = |store: &Store, keys: &[Vec<u8>], value: Option<&[u8]>| {
        let op = |k| value.map_or(KvOp::Delete(k), |v| KvOp::Put(k, v));
        let ops: Vec<_> = keys.iter().map(|k| op(k)).collect();
        store.commit_kv_ops(&ops, DEFAULT_KV_COMMIT_TIMEOUT)
    };
    let mut accepted: Vec<_> = (0..36_000).map(|row| key(row * 1000)).collect();
    for keys in accepted.chunks(1_000) {
        write(&store, keys, Some(&[7; 200])).unwrap();
    }
    store.flush_delta_overlay().unwrap();
    let between = |writer: u32| {
        let mut taken = Vec::new();
        let scatter = |row: u32| key(row * 7919 % 36_000 * 1000 + 1 + writer);
        for first in (0..36_000).step_by(500) {
            let keys: Vec<_> = (first..first + 500).map(scatter).collect();
            match write(&store, &keys, Some(b"7")) {
                Ok(()) => taken.extend(keys),
                Err(Error::ResourceExhausted(_)) => break,
                Err(error) => panic!("unexpected: {error}"),
            }
        }
        taken
    };
    thread::scope(|scope| {
        let writers: Vec<_> = (0..4).map(|w| scope.spawn(move || between(w))).collect();
        accepted.extend(writers.into_iter().flat_map(|w| w.join().unwrap()));
    });
    accepted.sort_unstable();
    store.flush_delta_overlay().unwrap();
    drop(store);
    // A batch that cannot be counted leaf by leaf in the memory there is still goes in.
    let store = open_store(&path, Limits::for_memory_budget(8 * 1024 * 1024).unwrap());
    let absent: Vec<_> = (0..40_000).map(|row| key(row * 1000 + 500)).collect();
    write(&store, &absent, None).unwrap();
    drop(store);
    let store = open_store(&path, Limits::default());
    let held = drain_forward(&store.snapshot().unwrap());
    assert!(held.iter().map(|(key, _)| key).eq(&accepted));
    for keys in accepted.chunks(2_000) {
        write(&store, keys, None).unwrap();
    }
    store.flush_delta_overlay().unwrap();
    assert!(drain_forward(&store.snapshot().unwrap()).is_empty());
}

fn sustained_flush_recovery(total_ops: u32, threshold: usize) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("overlay-sustained-20k.img");
    let limits = Limits::for_memory_budget(8 * 1024 * 1024).unwrap();
    {
        let store = create_store(&path, 2048 * 1024 * 1024, limits.clone());
        store.set_overlay_flush_threshold_bytes(threshold).unwrap();
        let gen_start = store.generation().unwrap();
        for i in 0..total_ops {
            let key = format!("s20k/{i:05}").into_bytes();
            let val = format!("val/{i:05}").into_bytes();
            store.put_kv(&key, &val).unwrap();
            if i % 2500 == 1000 {
                let snap = store.snapshot().unwrap();
                assert_eq!(snap.get(&key).unwrap().unwrap().as_slice(), val.as_slice());
            }
        }
        assert!(
            store.generation().unwrap() > gen_start,
            "writes must trigger background/hard CoW flushes"
        );
        assert_eq!(
            store.get(b"s20k/00000").unwrap().unwrap().as_slice(),
            b"val/00000"
        );
        assert_eq!(
            store
                .get(format!("s20k/{:05}", total_ops - 1).as_bytes())
                .unwrap()
                .unwrap()
                .as_slice(),
            format!("val/{:05}", total_ops - 1).as_bytes()
        );
        // Drop without drain while background flusher may be active; BgFlushOwner::drop joins cleanly.
    }
    let reopened = open_store(&path, limits);
    for idx in [
        0u32,
        123,
        4096.min(total_ops / 2),
        12_345.min(total_ops - 2),
        total_ops - 1,
    ] {
        let key = format!("s20k/{idx:05}").into_bytes();
        let val = format!("val/{idx:05}").into_bytes();
        assert_eq!(
            reopened.get(&key).unwrap().unwrap().as_slice(),
            val.as_slice()
        );
    }
}

/// Counts what submissions do with what they own: `[handed over, released]`.
struct Probe(Arc<[AtomicUsize; 2]>, bool);
impl CommitGuard for Probe {
    fn hand_over(&mut self) {
        self.1 = true;
        self.0[0].fetch_add(1, Relaxed);
    }
}
impl Drop for Probe {
    fn drop(&mut self) {
        self.0[1].fetch_add(usize::from(!self.1), Relaxed);
    }
}

/// Reports its hand-over, then holds its writer until it is let go.
struct Gate(mpsc::Sender<()>, mpsc::Receiver<()>);
impl CommitGuard for Gate {
    fn hand_over(&mut self) {
        let _ = self.0.send(());
        let _ = self.1.recv_timeout(Duration::from_secs(5));
    }
}

#[test]
fn a_queued_submission_hands_over_before_another_thread_writes_it() {
    let dir = tempfile::tempdir().unwrap();
    let store = create(&dir.path().join("image"), Limits::default());
    let (first, leading) = mpsc::channel();
    let (second, queued) = mpsc::channel();
    let (go, held_up) = mpsc::channel();
    let open = mpsc::channel().1;
    let write = |gate| {
        let mut held = CommitGuards::new();
        held.push(Box::new(gate));
        let ops = &[KvOp::Put(b"key", b"value")];
        store
            .commit_kv_ops(KvWrite { ops, held }, DEFAULT_KV_COMMIT_TIMEOUT)
            .unwrap();
    };
    thread::scope(|scope| {
        scope.spawn(|| write(Gate(first, held_up)));
        leading.recv().unwrap();
        scope.spawn(|| write(Gate(second, open)));
        let handed = queued.recv_timeout(Duration::from_secs(2));
        go.send(()).unwrap();
        assert!(handed.is_ok());
    });
}

#[test]
fn a_submission_releases_before_its_commit_border_and_never_after() {
    const HANDED: [usize; 2] = [1, 0];
    const RELEASED: [usize; 2] = [0, 1];
    let dir = tempfile::tempdir().unwrap();
    let seen = Arc::<[AtomicUsize; 2]>::default();
    let taken = || seen.each_ref().map(|count| count.swap(0, Relaxed));
    let probe = || Box::new(Probe(seen.clone(), false));
    let wait = DEFAULT_KV_COMMIT_TIMEOUT;
    let deadline = KvCommitDeadline {
        operation: OperationId(1),
        before_ms: u64::MAX,
    };
    let long = [0u8; 8193];
    let (put, refused) = ([KvOp::Put(b"key", b"value")], [KvOp::Put(&long, b"value")]);
    let present = [KvGuard::Equal(b"key", b"value")];
    // (writer, predicates, operations, the log write fails after its frame, expected)
    let rows = [
        (0, &[][..], &refused, false, RELEASED),
        (0, &[], &put, false, HANDED),
        (1, &present, &put, false, RELEASED),
        (2, &present, &put, false, RELEASED),
        (0, &[], &put, true, HANDED),
        (1, &[], &put, true, HANDED),
    ];
    for (row, (writer, guards, ops, broken, expected)) in rows.into_iter().enumerate() {
        let store = create(&dir.path().join(format!("w{row}")), Limits::default());
        if broken {
            store.inject_overlay_wal_sync_failure_after_write().unwrap();
        }
        let mut held = CommitGuards::new();
        held.push(probe());
        let write = KvWrite { ops, held };
        let done = match writer {
            0 => store.commit_kv_ops(write, wait).is_ok(),
            1 => store
                .commit_kv_ops_checked(guards, write, wait)
                .is_ok_and(|applied| applied),
            _ => store
                .commit_kv_ops_before(1, deadline, guards, write, wait)
                .is_ok_and(|applied| applied),
        };
        assert_eq!((taken(), done), (expected, row == 1), "writer row {row}");
    }
    // Each device write of a transaction failed in turn: released up to the border, then kept.
    let mut kept = Vec::new();
    for event in 1.. {
        let store = create(&dir.path().join(format!("d{event}")), Limits::default());
        let mut tx = store.begin_write().unwrap();
        tx.put(b"cow", b"value").unwrap();
        tx.attach_commit_guard(probe());
        let action = FaultAction::FailBefore;
        tx.inject_fault(Some(FaultInjection { event, action }))
            .unwrap();
        if tx.commit().is_ok() {
            break;
        }
        kept.push(taken() == HANDED);
    }
    assert!(kept.is_sorted() && kept.first() == Some(&false) && kept.last() == Some(&true));
}
