use crate::support::{create_arc_store, create_store, drain_forward, open_store};
use std::{
    collections::BTreeMap,
    path::Path,
    sync::{Arc, Barrier, mpsc},
    thread,
    time::{Duration, Instant},
};
use volume::{
    DEFAULT_KV_COMMIT_TIMEOUT, Error, KvOp, Limits, PAGE_BYTES, Store,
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
fn base_export_preserves_position_on_row_budget_error() {
    let dir = tempfile::tempdir().unwrap();
    let store = create(
        &dir.path().join("base-export"),
        Limits {
            max_result_bytes: 1024,
            ..Limits::default()
        },
    );
    store
        .transaction(|tx| {
            tx.put(b"a", b"first")?;
            tx.put(b"b", &[0; PAGE_BYTES])?;
            tx.put(b"c", b"last")
        })
        .unwrap();
    let mut export = store.export(None).unwrap();
    assert_eq!(export.next_row().unwrap().unwrap().key(), b"a");
    for _ in 0..2 {
        assert!(matches!(
            export.next_row(),
            Err(Error::ResourceExhausted(_))
        ));
    }
    let mut resumed = store.export(Some(b"b")).unwrap();
    assert_eq!(resumed.next_row().unwrap().unwrap().key(), b"c");
    assert!(resumed.next_row().unwrap().is_none());
}

#[test]
fn mixed_export_orders_keys_before_charging_stored_rows() {
    let dir = tempfile::tempdir().unwrap();
    let store = create(
        &dir.path().join("mixed-export"),
        Limits {
            max_result_bytes: 1024,
            ..Limits::default()
        },
    );
    store
        .transaction(|tx| {
            tx.put(b"a", &[0; PAGE_BYTES])?;
            tx.put(b"c", &[0; PAGE_BYTES + 1])?;
            tx.put(b"e", b"last")
        })
        .unwrap();
    store
        .commit_kv_ops(
            &[
                KvOp::Delete(b"a"),
                KvOp::Put(b"b", b"first visible row"),
                KvOp::Put(b"d", b"after oversized row"),
            ],
            DEFAULT_KV_COMMIT_TIMEOUT,
        )
        .unwrap();
    assert_eq!(store.overlay_pending_ops(), 3);

    let mut export = store.export(None).unwrap();
    let first = export.next_row().unwrap().unwrap();
    assert_eq!(
        (first.key(), first.value()),
        (&b"b"[..], &b"first visible row"[..])
    );
    for _ in 0..2 {
        assert!(matches!(
            export.next_row(),
            Err(Error::ResourceExhausted(_))
        ));
    }
    let mut resumed = store.export(Some(b"c")).unwrap();
    assert_eq!(resumed.next_row().unwrap().unwrap().key(), b"d");
    assert_eq!(resumed.next_row().unwrap().unwrap().key(), b"e");
    assert!(resumed.next_row().unwrap().is_none());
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
    let payload_addr = tx.append_bytes(b"raw payload").unwrap();
    let mut pending = [0u8; 11];
    tx.read_bytes(payload_addr, &mut pending).unwrap();
    assert_eq!(&pending, b"raw payload");
    assert!(old.read_bytes(payload_addr, &mut pending).is_err());
    tx.put(b"key", b"new").unwrap();
    tx.put(b"other", b"after").unwrap();
    tx.put(b"location", &payload_addr.encode()).unwrap();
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
    assert_eq!(
        volume::Address::decode(&reopened.get(b"location").unwrap().unwrap()).unwrap(),
        payload_addr
    );
    let mut output = [0u8; 11];
    reopened.read_bytes(payload_addr, &mut output).unwrap();
    assert_eq!(&output, b"raw payload");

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
fn writer_waiters_drain_notifications_and_geometry_drain_lifecycle() {
    let dir = tempfile::tempdir().unwrap();
    {
        let path = dir.path().join("waiters");
        let store = create(
            &path,
            Limits {
                max_write_waiters: 1,
                ..Limits::default()
            },
        );
        store
            .transaction(|tx| tx.put(b"stable", b"before"))
            .unwrap();
        let generation = store.generation().unwrap();
        let mut held = store.begin_write().unwrap();
        held.put(b"stable", b"held commit").unwrap();
        let waiting = store.clone();
        let (finished, result) = mpsc::channel();
        let worker = thread::spawn(move || {
            finished
                .send(waiting.transaction_wait(Duration::from_secs(2), |tx| {
                    assert_eq!(tx.get(b"stable")?.unwrap().as_slice(), b"held commit");
                    let address = tx.append_bytes(b"queued payload")?;
                    tx.put(b"queued", &address.encode())?;
                    Ok(address)
                }))
                .unwrap();
        });
        let deadline = Instant::now() + Duration::from_secs(1);
        while store.activity().write_waiters != 1 {
            assert!(Instant::now() < deadline);
            thread::yield_now();
        }
        assert!(matches!(
            store.begin_write_wait(Duration::ZERO),
            Err(Error::ResourceExhausted(_))
        ));
        held.commit().unwrap();
        let address = result
            .recv_timeout(Duration::from_secs(3))
            .unwrap()
            .unwrap();
        worker.join().unwrap();
        assert_eq!(store.generation().unwrap(), generation + 2);

        let held = store.begin_write().unwrap();
        let queued = store.clone();
        let (writer_done, writer_result) = mpsc::channel();
        let writer = thread::spawn(move || {
            writer_done
                .send(
                    queued
                        .begin_write_wait(Duration::from_secs(3))
                        .map(|tx| tx.abort()),
                )
                .unwrap();
        });
        let deadline = Instant::now() + Duration::from_secs(1);
        while store.activity().write_waiters != 1 {
            assert!(Instant::now() < deadline);
            thread::yield_now();
        }
        let draining = store.clone();
        let (done, drain_result) = mpsc::channel();
        let drainer =
            thread::spawn(move || done.send(draining.drain(Duration::from_secs(3))).unwrap());
        assert!(matches!(
            writer_result.recv_timeout(Duration::from_secs(1)).unwrap(),
            Err(Error::ResourceExhausted(_))
        ));
        assert!(matches!(
            drain_result.try_recv(),
            Err(mpsc::TryRecvError::Empty)
        ));
        held.abort().unwrap();
        drain_result
            .recv_timeout(Duration::from_secs(1))
            .unwrap()
            .unwrap();
        writer.join().unwrap();
        drainer.join().unwrap();
        assert_eq!(store.activity().write_waiters, 0);
        drop(store);

        let reopened = open_store(&path, Limits::default());
        assert_eq!(bytes(&reopened, b"stable").unwrap(), b"held commit");
        let mut payload = [0; 14];
        reopened.read_bytes(address, &mut payload).unwrap();
        assert_eq!(&payload, b"queued payload");
    }

    let path = dir.path().join("control");
    let added = dir.path().join("added");
    let store = create(&path, Limits::default());
    let id = store.id();
    store.transaction(|tx| tx.put(b"key", b"value")).unwrap();
    assert!(
        matches!(
            store.join_image(&added, CAPACITY),
            Err(Error::ResourceExhausted(_))
        ) && !added.exists()
    );

    let first = store.snapshot().unwrap();
    let last = first.try_clone().unwrap();
    let draining = store.clone();
    let (done, result) = mpsc::channel();
    let worker = thread::spawn(move || done.send(draining.drain(Duration::from_secs(3))).unwrap());
    let deadline = Instant::now() + Duration::from_secs(1);
    while !store.is_draining() {
        assert!(Instant::now() < deadline);
        thread::yield_now();
    }
    assert!(
        store.get(b"key").is_err() && first.get(b"key").unwrap().unwrap().as_slice() == b"value"
    );
    drop(first);
    assert!(result.recv_timeout(Duration::from_millis(20)).is_err());
    drop(last);
    result
        .recv_timeout(Duration::from_secs(1))
        .unwrap()
        .unwrap();
    worker.join().unwrap();

    let device = store.join_image(&added, CAPACITY).unwrap();
    assert_eq!(device, 1);
    store.grow_image(device, CAPACITY * 2).unwrap();
    assert_eq!(store.stats().unwrap().devices[1].capacity, CAPACITY * 2);
    assert!(store.snapshot().is_err());
    drop(store);
    let reopened = Store::new(Group::open(&[path, added]).unwrap(), Limits::default()).unwrap();
    assert_eq!(
        (reopened.id(), bytes(&reopened, b"key").unwrap().as_slice()),
        (id, b"value".as_slice())
    );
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

        let mut abandoned = None;
        assert!(matches!(
            store.transaction_wait::<()>(Duration::from_secs(1), |tx| {
                abandoned = Some(tx.append_bytes(b"discard")?);
                tx.put(b"stable", b"unacked")?;
                Err(Error::InvalidArgument("injected".into()))
            }),
            Err(Error::InvalidArgument(ref m)) if m == "injected"
        ));
        assert!(store.read_bytes(abandoned.unwrap(), &mut [0; 7]).is_err());

        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _ = store.transaction_wait::<()>(Duration::from_secs(1), |tx| {
                    tx.append_bytes(b"discard")?;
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
fn auto_floor_20mib_store_and_elastic_reclaim_serve_general_pressure_without_oom() {
    let dir = tempfile::tempdir().unwrap();
    let limits = Limits::for_memory_budget(volume::MIN_AUTO_MEMORY_BYTES).unwrap();
    assert_eq!(
        (limits.memory_bytes, limits.cache_bytes),
        (20 * 1024 * 1024, 12 * 1024 * 1024)
    );
    let store = create(&dir.path().join("elastic-20m"), limits.clone());
    for batch in 0u32..10 {
        store
            .transaction(|tx| {
                for j in 0u32..100 {
                    let id = batch * 100 + j;
                    tx.put(format!("elastic/{id:06}").as_bytes(), &[id as u8; 512])?;
                }
                Ok(())
            })
            .unwrap();
    }
    let snapshot = store.snapshot().unwrap();
    for id in 0u32..1000 {
        assert_eq!(
            snapshot
                .get(format!("elastic/{id:06}").as_bytes())
                .unwrap()
                .unwrap()
                .len(),
            512
        );
    }
    drop(snapshot);
    let before = store.budget_stats();
    assert!(before.cache_bytes > 64 * 1024 && before.used_bytes <= limits.memory_bytes);
    let lease = store
        .reserve_memory(
            limits.memory_bytes - (before.used_bytes - before.cache_bytes) - (1024 * 1024),
        )
        .unwrap();
    let during = store.budget_stats();
    assert!(
        during.used_bytes <= limits.memory_bytes
            && during.cache_bytes < before.cache_bytes
            && during.peak_bytes <= limits.memory_bytes
    );
    drop(lease);
    assert_eq!(
        (
            store.get(b"elastic/000000").unwrap().unwrap().len(),
            store.get(b"elastic/000999").unwrap().unwrap().len()
        ),
        (512, 512)
    );
    Limits::from_system().validate().unwrap();
}

#[test]
fn delta_overlay_two_tier_reads_bounded_auto_flush_and_rpo_zero_recovery() {
    {
        let dir = tempfile::tempdir().unwrap();
        let store = create(&dir.path().join("overlay-reads.img"), Limits::default());
        let mut model: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
        store
            .transaction(|tx| {
                for i in 0u16..100 {
                    let (k, v) = (
                        format!("k/{i:04}").into_bytes(),
                        format!("base-{i:04}").into_bytes(),
                    );
                    tx.put(&k, &v)?;
                    model.insert(k, v);
                }
                Ok(())
            })
            .unwrap();
        let gen_base = store.generation().unwrap();
        let snap_before = store.snapshot().unwrap();

        for i in 0u16..120 {
            let key = format!("k/{i:04}").into_bytes();
            if i % 5 == 0 {
                store.delete_kv(&key).unwrap();
                model.remove(&key);
            } else if i % 2 == 0 || i >= 100 {
                let val = format!("overlay-{i:04}").into_bytes();
                store.put_kv(&key, &val).unwrap();
                model.insert(key, val);
            }
        }
        store
            .commit_kv_ops(
                &[
                    KvOp::Put(b"k/0000", b"resurrected-0000"),
                    KvOp::Delete(b"k/0002"),
                    KvOp::Put(b"k/0119", b"updated-0119"),
                ],
                DEFAULT_KV_COMMIT_TIMEOUT,
            )
            .unwrap();
        model.insert(b"k/0000".to_vec(), b"resurrected-0000".to_vec());
        model.remove(b"k/0002".as_slice());
        model.insert(b"k/0119".to_vec(), b"updated-0119".to_vec());

        assert_eq!(store.generation().unwrap(), gen_base);
        assert!(store.overlay_pending_ops() > 0);
        assert_eq!(
            (
                snap_before.get(b"k/0000").unwrap().unwrap().as_slice(),
                snap_before.get(b"k/0002").unwrap().unwrap().as_slice()
            ),
            (b"base-0000".as_slice(), b"base-0002".as_slice())
        );
        assert!(snap_before.get(b"k/0119").unwrap().is_none());

        let snap_merged = store.snapshot().unwrap();
        assert_eq!(
            (
                snap_merged.get(b"k/0000").unwrap().unwrap().as_slice(),
                snap_merged.get(b"k/0003").unwrap().unwrap().as_slice(),
                snap_merged.get(b"k/0119").unwrap().unwrap().as_slice()
            ),
            (
                b"resurrected-0000".as_slice(),
                b"base-0003".as_slice(),
                b"updated-0119".as_slice()
            )
        );
        assert!(
            snap_merged.get(b"k/0002").unwrap().is_none()
                && snap_merged.get(b"k/0005").unwrap().is_none()
        );

        let expected: Vec<(Vec<u8>, Vec<u8>)> =
            model.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        assert_eq!(drain_forward(&snap_merged), expected);

        let (mut reverse, mut rev_cursor) = (Vec::new(), None);
        loop {
            let page = snap_merged.scan_reverse(rev_cursor.as_deref(), 11).unwrap();
            reverse.extend(page.entries.clone());
            rev_cursor = page.next_cursor.clone();
            if rev_cursor.is_none() {
                break;
            }
        }
        let mut expected_rev = expected.clone();
        expected_rev.reverse();
        assert_eq!(reverse, expected_rev);

        let (mut exported, mut export) = (
            Vec::new(),
            snap_merged.try_clone().unwrap().export(None).unwrap(),
        );
        while let Some(row) = export.next_row().unwrap() {
            exported.push((row.key().to_vec(), row.value().to_vec()));
        }
        assert_eq!(exported, expected);

        let stats = store.flush_delta_overlay().unwrap();
        assert!(
            stats.flushed_ops > 0 && stats.flushed_bytes > 0 && stats.generation == gen_base + 1
        );
        assert_eq!(
            (
                store.overlay_pending_ops(),
                store.overlay_pending_bytes(),
                store.flush_delta_overlay().unwrap().flushed_ops
            ),
            (0, 0, 0)
        );
        assert_eq!(
            snap_before.get(b"k/0002").unwrap().unwrap().as_slice(),
            b"base-0002"
        );
        assert!(
            store.get(b"k/0002").unwrap().is_none()
                && store.get(b"k/0000").unwrap().unwrap().as_slice() == b"resurrected-0000"
        );
    }
    {
        let dir = tempfile::tempdir().unwrap();
        let store = create(
            &dir.path().join("overlay-autoflush.img"),
            Limits::for_memory_budget(4 * 1024 * 1024).unwrap(),
        );
        assert_eq!(store.overlay_flush_threshold_bytes(), 256 * 1024);
        store.set_overlay_flush_threshold_bytes(16 * 1024).unwrap();
        let (baseline, gen0, payload) = (
            store.budget_stats(),
            store.generation().unwrap(),
            vec![0x5Au8; 2048],
        );
        let baseline_general = baseline.used_bytes - baseline.cache_bytes;
        for i in 0u32..4 {
            store
                .put_kv(format!("auto/{i:04}").as_bytes(), &payload)
                .unwrap();
        }
        assert_eq!(
            (store.generation().unwrap(), store.overlay_pending_ops()),
            (gen0, 4)
        );
        assert!(
            store.budget_stats().used_bytes - store.budget_stats().cache_bytes > baseline_general
        );
        for i in 4u32..10 {
            store
                .put_kv(format!("auto/{i:04}").as_bytes(), &payload)
                .unwrap();
        }
        assert!(store.generation().unwrap() > gen0 && store.overlay_pending_bytes() < 16 * 1024);
        for i in 0u32..10 {
            assert_eq!(
                store
                    .get(format!("auto/{i:04}").as_bytes())
                    .unwrap()
                    .unwrap()
                    .as_slice(),
                payload
            );
        }
        store.flush_delta_overlay().unwrap();
        let after = store.budget_stats();
        assert_eq!(
            (
                store.overlay_pending_ops(),
                after.used_bytes - after.cache_bytes
            ),
            (0, baseline_general)
        );
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("overlay-rpo0.img");
    let store = create(&path, Limits::default());
    store
        .transaction(|tx| {
            tx.put(b"base/keep", b"from-tree")?;
            tx.put(b"base/overwrite", b"stale-tree")?;
            tx.put(b"base/delete", b"doomed-tree")
        })
        .unwrap();
    store
        .commit_kv_ops(
            &[
                KvOp::Put(b"base/overwrite", b"fresh-overlay"),
                KvOp::Delete(b"base/delete"),
                KvOp::Put(b"wal/only-1", &[0xCD; 8192]),
            ],
            DEFAULT_KV_COMMIT_TIMEOUT,
        )
        .unwrap();
    store.put_kv(b"wal/only-2", b"second-batch").unwrap();
    assert!(store.overlay_pending_ops() > 0);
    drop(store);

    let reopened = open_store(&path, Limits::default());
    assert_eq!(
        (
            bytes(&reopened, b"base/keep").unwrap().as_slice(),
            bytes(&reopened, b"base/overwrite").unwrap().as_slice(),
            bytes(&reopened, b"wal/only-1").unwrap().as_slice(),
            bytes(&reopened, b"wal/only-2").unwrap().as_slice()
        ),
        (
            b"from-tree".as_slice(),
            b"fresh-overlay".as_slice(),
            &[0xCD; 8192][..],
            b"second-batch".as_slice()
        )
    );
    assert!(reopened.get(b"base/delete").unwrap().is_none());
    let keys: Vec<Vec<u8>> = reopened
        .scan(None, 16)
        .unwrap()
        .entries
        .iter()
        .map(|(k, _)| k.clone())
        .collect();
    assert_eq!(
        keys,
        vec![
            b"base/keep".to_vec(),
            b"base/overwrite".to_vec(),
            b"wal/only-1".to_vec(),
            b"wal/only-2".to_vec()
        ]
    );
    reopened.flush_delta_overlay().unwrap();
    reopened.put_kv(b"wal/epoch-2", b"after-ckpt").unwrap();
    drop(reopened);

    let reopened2 = open_store(&path, Limits::default());
    assert_eq!(
        (
            bytes(&reopened2, b"wal/epoch-2").unwrap().as_slice(),
            bytes(&reopened2, b"wal/only-1").unwrap().as_slice()
        ),
        (b"after-ckpt".as_slice(), &[0xCD; 8192][..])
    );
    assert!(reopened2.get(b"base/delete").unwrap().is_none());
}

#[test]
fn delta_overlay_bulk_writes_memory_lease_consistency_and_cow_flush() {
    let dir = tempfile::tempdir().unwrap();
    let store = create_store(
        &dir.path().join("overlay-bulk-500.img"),
        64 << 20,
        Limits::for_memory_budget(16 * 1024 * 1024).unwrap(),
    );
    let mut effective: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    store
        .transaction(|tx| {
            for i in 0u32..100 {
                let (k, v) = (
                    format!("bulk/{i:04}").into_bytes(),
                    format!("tree-base-{i:04}").into_bytes(),
                );
                tx.put(&k, &v)?;
                effective.insert(k, v);
            }
            Ok(())
        })
        .unwrap();

    let (gen_before, baseline) = (store.generation().unwrap(), store.budget_stats());
    let baseline_general = baseline.used_bytes - baseline.cache_bytes;
    let mut overlay: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();
    let (mut snap150, mut snap350) = (None, None);

    for step in 0u32..560 {
        let (k, v) = (
            format!("bulk/{step:04}").into_bytes(),
            vec![(step % 251) as u8; 48 + (step as usize % 64)],
        );
        store.put_kv(&k, &v).unwrap();
        overlay.insert(k.clone(), Some(v.clone()));
        effective.insert(k, v);
        if step > 10 && step % 7 == 0 {
            let victim = format!("bulk/{:04}", step - 5).into_bytes();
            store.delete_kv(&victim).unwrap();
            overlay.insert(victim.clone(), None);
            effective.remove(&victim);
        }
        if step > 20 && step % 9 == 0 {
            let (t, u) = (
                format!("bulk/{:04}", step - 12).into_bytes(),
                format!("updated-{step:04}-payload").into_bytes(),
            );
            store.put_kv(&t, &u).unwrap();
            overlay.insert(t.clone(), Some(u.clone()));
            effective.insert(t, u);
        }
        if step == 149 {
            snap150 = Some((
                store.snapshot().unwrap(),
                effective.clone().into_iter().collect::<Vec<_>>(),
            ));
        }
        if step == 349 {
            snap350 = Some((
                store.snapshot().unwrap(),
                effective.clone().into_iter().collect::<Vec<_>>(),
            ));
        }
    }
    store
        .commit_kv_ops(
            &[
                KvOp::Put(b"bulk/0000", b"batch-first"),
                KvOp::Put(b"bulk/0000", b"batch-second"),
                KvOp::Delete(b"bulk/0001"),
                KvOp::Put(b"bulk/0002", b"resurrect-2"),
                KvOp::Delete(b"bulk/0002"),
            ],
            DEFAULT_KV_COMMIT_TIMEOUT,
        )
        .unwrap();
    overlay.insert(b"bulk/0000".to_vec(), Some(b"batch-second".to_vec()));
    effective.insert(b"bulk/0000".to_vec(), b"batch-second".to_vec());
    for d in [b"bulk/0001".as_slice(), b"bulk/0002"] {
        overlay.insert(d.to_vec(), None);
        effective.remove(d);
    }

    let expected_bytes: usize = overlay
        .iter()
        .map(|(k, v)| 64 + k.len() + v.as_ref().map_or(0, Vec::len))
        .sum();
    assert_eq!(
        (
            store.generation().unwrap(),
            store.overlay_pending_ops(),
            store.overlay_pending_bytes()
        ),
        (gen_before, overlay.len(), expected_bytes)
    );
    for (s, m) in [snap150.take().unwrap(), snap350.take().unwrap()] {
        assert_eq!(drain_forward(&s), m);
    }
    let after_writes = store.budget_stats();
    assert_eq!(
        after_writes.used_bytes - after_writes.cache_bytes - baseline_general,
        expected_bytes
    );

    let (snap_merged, expected_eff) = (
        store.snapshot().unwrap(),
        effective.into_iter().collect::<Vec<_>>(),
    );
    assert_eq!(drain_forward(&snap_merged), expected_eff);
    let stats = store.flush_delta_overlay().unwrap();
    assert_eq!(
        (
            stats.flushed_ops,
            stats.flushed_bytes,
            stats.generation,
            store.overlay_pending_ops(),
            store.overlay_pending_bytes()
        ),
        (overlay.len(), expected_bytes, gen_before + 1, 0, 0)
    );
    assert_eq!(drain_forward(&snap_merged), expected_eff);
    drop(snap_merged);
    let after_flush = store.budget_stats();
    assert_eq!(
        after_flush.used_bytes - after_flush.cache_bytes,
        baseline_general
    );

    let snap_flushed = store.snapshot().unwrap();
    assert_eq!(drain_forward(&snap_flushed), expected_eff);
    assert!(
        snap_flushed.get(b"bulk/0001").unwrap().is_none()
            && snap_flushed.get(b"bulk/0002").unwrap().is_none()
    );
    assert_eq!(
        snap_flushed.get(b"bulk/0000").unwrap().unwrap().as_slice(),
        b"batch-second"
    );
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
    assert_eq!(
        mid.used_bytes - mid.cache_bytes - baseline_general,
        store.overlay_pending_bytes()
    );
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

#[test]
fn delta_overlay_concurrent_group_commit_zero_copy_and_soft_watermark_lease_accuracy() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("overlay-concurrent-zc-sw.img");
    let limits = Limits::for_memory_budget(4 * 1024 * 1024).unwrap();
    let store = create_arc_store(&path, CAPACITY, limits.clone());
    store.set_overlay_flush_threshold_bytes(32 * 1024).unwrap();
    let baseline = store.budget_stats();
    let baseline_general = baseline.used_bytes - baseline.cache_bytes;
    let (threads, ops_per_thread) = (8usize, 16usize);
    let barrier = Arc::new(Barrier::new(threads));
    let handles: Vec<_> = (0..threads)
        .map(|tid| {
            let (store, barrier) = (Arc::clone(&store), Arc::clone(&barrier));
            std::thread::spawn(move || {
                barrier.wait();
                for step in 0..ops_per_thread {
                    let key = format!("cgc/{tid:02}/{step:03}");
                    if step % 4 == 3 {
                        let victim = format!("cgc/{tid:02}/{:03}", step - 1);
                        store
                            .commit_kv_ops(
                                &[
                                    KvOp::Put(key.as_bytes(), b"batch-live"),
                                    KvOp::Delete(victim.as_bytes()),
                                ],
                                DEFAULT_KV_COMMIT_TIMEOUT,
                            )
                            .unwrap();
                    } else {
                        store
                            .put_kv(key.as_bytes(), &vec![(tid * 17 + step) as u8; 768])
                            .unwrap();
                    }
                }
            })
        })
        .collect();
    for handle in handles {
        handle.join().unwrap();
    }

    store.flush_delta_overlay().unwrap();
    let after_flush = store.budget_stats();
    assert_eq!(
        (
            store.overlay_pending_ops(),
            store.overlay_pending_bytes(),
            after_flush.used_bytes - after_flush.cache_bytes
        ),
        (0, 0, baseline_general)
    );

    let mut expected: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    for tid in 0..threads {
        for step in 0..ops_per_thread {
            let key = format!("cgc/{tid:02}/{step:03}").into_bytes();
            if step % 4 == 3 {
                expected.insert(key, b"batch-live".to_vec());
            } else if step % 4 != 2 {
                expected.insert(key, vec![(tid * 17 + step) as u8; 768]);
            }
        }
    }
    for (k, v) in &expected {
        assert_eq!(store.get(k).unwrap().unwrap().as_slice(), v.as_slice());
    }
    for tid in 0..threads {
        for step in (2..ops_per_thread).step_by(4) {
            assert!(
                store
                    .get(format!("cgc/{tid:02}/{step:03}").as_bytes())
                    .unwrap()
                    .is_none()
            );
        }
    }
    drop(store);
    let reopened = open_store(&path, limits);
    for (k, v) in &expected {
        assert_eq!(reopened.get(k).unwrap().unwrap().as_slice(), v.as_slice());
    }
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

#[test]
fn visit_inline_sorted_sees_unflushed_overlay_puts_overwrites_tombstones_and_empty_parity() {
    let dir = tempfile::tempdir().unwrap();
    let store = create(
        &dir.path().join("inline-sorted-overlay.img"),
        Limits::default(),
    );
    store
        .transaction(|tx| {
            tx.put(b"a", b"tree-a")?;
            tx.put(b"b", b"tree-b")?;
            tx.put(b"c", b"tree-c")?;
            tx.put(b"e", b"tree-e")?;
            tx.put(b"g", b"tree-g")
        })
        .unwrap();

    let snap_empty = store.snapshot().unwrap();
    let probe_empty: [&[u8]; 7] = [b"a", b"b", b"c", b"d", b"e", b"g", b"z"];
    let mut seen_empty = Vec::new();
    snap_empty
        .visit_inline_sorted(&probe_empty, |idx, val| {
            seen_empty.push((idx, val.map(<[u8]>::to_vec)));
            Ok(())
        })
        .unwrap();
    assert_eq!(
        seen_empty,
        vec![
            (0, Some(b"tree-a".to_vec())),
            (1, Some(b"tree-b".to_vec())),
            (2, Some(b"tree-c".to_vec())),
            (3, None),
            (4, Some(b"tree-e".to_vec())),
            (5, Some(b"tree-g".to_vec())),
            (6, None),
        ]
    );

    let big_overlay_val = vec![0xABu8; 512];
    store
        .commit_kv_ops(
            &[
                KvOp::Put(b"a", b"ov-a"),
                KvOp::Delete(b"b"),
                KvOp::Put(b"d", &big_overlay_val),
                KvOp::Put(b"f", b"transient-f"),
                KvOp::Delete(b"f"),
                KvOp::Delete(b"g"),
                KvOp::Put(b"g", b"resurrect-g"),
            ],
            DEFAULT_KV_COMMIT_TIMEOUT,
        )
        .unwrap();
    assert!(store.overlay_pending_ops() > 0);

    let snap_overlay = store.snapshot().unwrap();
    let probe: [&[u8]; 9] = [b"a", b"b", b"c", b"d", b"d", b"e", b"f", b"g", b"h"];
    let mut seen = Vec::new();
    snap_overlay
        .visit_inline_sorted(&probe, |idx, val| {
            seen.push((idx, val.map(<[u8]>::to_vec)));
            Ok(())
        })
        .unwrap();
    assert_eq!(
        seen,
        vec![
            (0, Some(b"ov-a".to_vec())),
            (1, None),
            (2, Some(b"tree-c".to_vec())),
            (3, Some(big_overlay_val.clone())),
            (4, Some(big_overlay_val)),
            (5, Some(b"tree-e".to_vec())),
            (6, None),
            (7, Some(b"resurrect-g".to_vec())),
            (8, None),
        ]
    );

    // All-overlay-hits path and empty-keys / unsorted validation parity.
    let mut all_overlay = Vec::new();
    snap_overlay
        .visit_inline_sorted(&[b"a", b"b", b"d"], |idx, val| {
            all_overlay.push((idx, val.map(<[u8]>::to_vec)));
            Ok(())
        })
        .unwrap();
    assert_eq!(
        all_overlay,
        vec![
            (0, Some(b"ov-a".to_vec())),
            (1, None),
            (2, Some(vec![0xABu8; 512])),
        ]
    );
    snap_overlay
        .visit_inline_sorted(&[], |_, _| panic!("empty keys must not invoke callback"))
        .unwrap();
    assert!(matches!(
        snap_overlay.visit_inline_sorted(&[b"b", b"a"], |_, _| Ok(())),
        Err(Error::InvalidArgument(_))
    ));

    // Earlier empty-overlay snapshot remains isolated.
    let mut seen_isolated = Vec::new();
    snap_empty
        .visit_inline_sorted(&probe_empty, |idx, val| {
            seen_isolated.push((idx, val.map(<[u8]>::to_vec)));
            Ok(())
        })
        .unwrap();
    assert_eq!(seen_isolated, seen_empty);

    // Flushed empty-overlay snapshot matches inline parity for inline keys.
    store.flush_delta_overlay().unwrap();
    let snap_flushed = store.snapshot().unwrap();
    let inline_probe: [&[u8]; 7] = [b"a", b"b", b"c", b"e", b"f", b"g", b"h"];
    let mut seen_flushed = Vec::new();
    snap_flushed
        .visit_inline_sorted(&inline_probe, |idx, val| {
            seen_flushed.push((idx, val.map(<[u8]>::to_vec)));
            Ok(())
        })
        .unwrap();
    assert_eq!(
        seen_flushed,
        vec![
            (0, Some(b"ov-a".to_vec())),
            (1, None),
            (2, Some(b"tree-c".to_vec())),
            (3, Some(b"tree-e".to_vec())),
            (4, None),
            (5, Some(b"resurrect-g".to_vec())),
            (6, None),
        ]
    );
}

#[test]
fn cached_key_absent_respects_unflushed_overlay_puts_and_tombstones() {
    let dir = tempfile::tempdir().unwrap();
    let store = create(
        &dir.path().join("cached-absent-overlay.img"),
        Limits::default(),
    );
    store
        .transaction(|tx| {
            tx.put(b"tree/delete-me", b"on-disk")?;
            tx.put(b"tree/keep", b"still-here")
        })
        .unwrap();

    // Warm the B+Tree leaf page into the page cache before mutating the overlay.
    let warm = store.snapshot().unwrap();
    assert_eq!(
        warm.get(b"tree/keep").unwrap().unwrap().as_slice(),
        b"still-here"
    );
    assert_eq!(
        warm.get(b"tree/delete-me").unwrap().unwrap().as_slice(),
        b"on-disk"
    );
    drop(warm);

    store
        .commit_kv_ops(
            &[
                KvOp::Put(b"overlay/new", b"wal-live"),
                KvOp::Delete(b"tree/delete-me"),
                KvOp::Put(b"overlay/put-then-del", b"temp"),
                KvOp::Delete(b"overlay/put-then-del"),
            ],
            DEFAULT_KV_COMMIT_TIMEOUT,
        )
        .unwrap();
    assert!(store.overlay_pending_ops() > 0);

    let snap = store.snapshot().unwrap();
    assert!(
        !snap.cached_key_absent(b"overlay/new"),
        "live unflushed overlay put must never falsely report absent"
    );
    assert!(
        snap.cached_key_absent(b"tree/delete-me"),
        "unflushed overlay tombstone over cached B+Tree key must report absent"
    );
    assert!(snap.cached_key_absent(b"overlay/put-then-del"));
    assert!(!snap.cached_key_absent(b"tree/keep"));
    assert!(snap.cached_key_absent(b"tree/never-written"));
}

#[test]
fn visit_prefix_changes_handles_wal_only_flushed_tombstones_and_noops() {
    let dir = tempfile::tempdir().unwrap();
    let store = create(
        &dir.path().join("prefix-changes-overlay.img"),
        Limits::default(),
    );
    store
        .transaction(|tx| {
            tx.put(b"p", b"header-0")?;
            tx.put(b"p/keep", b"same")?;
            tx.put(b"p/tree-del", b"doomed")?;
            tx.put(b"p/tree-upd", b"v1")?;
            tx.put(b"q/other", b"outside")
        })
        .unwrap();
    let snap0 = store.snapshot().unwrap();

    // (1) WAL-only delta (`previous.root() == self.root()`), (3) WAL delete of B+Tree key,
    // and (4) WAL put then WAL delete before `self` (no-op must not emit).
    store
        .commit_kv_ops(
            &[
                KvOp::Put(b"p", b"header-1"),
                KvOp::Put(b"p/wal-add", b"wal-v1"),
                KvOp::Put(b"p/tree-upd", b"v2-wal"),
                KvOp::Delete(b"p/tree-del"),
                KvOp::Put(b"p/noop", b"transient"),
                KvOp::Delete(b"p/noop"),
                KvOp::Put(b"q/other2", b"outside-2"),
            ],
            DEFAULT_KV_COMMIT_TIMEOUT,
        )
        .unwrap();
    let snap1 = store.snapshot().unwrap();
    assert_eq!(snap1.root(), snap0.root());

    let collect_changes = |curr: &volume::Snapshot, prev: &volume::Snapshot| {
        let mut out = Vec::new();
        curr.visit_prefix_changes(prev, b"p", |key, val| {
            out.push((key.to_vec(), val.map(<[u8]>::to_vec)));
            Ok(())
        })
        .unwrap();
        out
    };

    let expected_0_to_1 = vec![
        (b"p/tree-del".to_vec(), None),
        (b"p/tree-upd".to_vec(), Some(b"v2-wal".to_vec())),
        (b"p/wal-add".to_vec(), Some(b"wal-v1".to_vec())),
    ];
    assert_eq!(collect_changes(&snap1, &snap0), expected_0_to_1);

    // (2) WAL put followed by flush_delta_overlay(): unchanged key must NOT emit false change.
    store.flush_delta_overlay().unwrap();
    let snap2 = store.snapshot().unwrap();
    assert_ne!(snap2.root(), snap1.root());
    assert!(collect_changes(&snap2, &snap1).is_empty());
    assert_eq!(collect_changes(&snap2, &snap0), expected_0_to_1);

    // Mixed flushed + new WAL mutations relative to earlier overlay snapshot `snap1`.
    store
        .commit_kv_ops(
            &[KvOp::Delete(b"p/keep"), KvOp::Put(b"p/wal-add", b"wal-v2")],
            DEFAULT_KV_COMMIT_TIMEOUT,
        )
        .unwrap();
    let snap3 = store.snapshot().unwrap();
    assert_eq!(
        collect_changes(&snap3, &snap1),
        vec![
            (b"p/keep".to_vec(), None),
            (b"p/wal-add".to_vec(), Some(b"wal-v2".to_vec())),
        ]
    );
}

#[test]
fn overlay_write_guard_excludes_cow_writer_and_allows_concurrent_overlay_sessions() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("overlay-guard-exclusion.img");
    let limits = Limits::for_memory_budget(4 * 1024 * 1024).unwrap();
    let store = Arc::new(create(&path, limits));
    store.set_overlay_flush_threshold_bytes(2048).unwrap();

    // Multiple OverlayWriteGuards run concurrently while excluding non-blocking begin_write().
    let g1 = store
        .begin_overlay_write_wait(DEFAULT_KV_COMMIT_TIMEOUT)
        .unwrap();
    let g2 = store
        .begin_overlay_write_wait(DEFAULT_KV_COMMIT_TIMEOUT)
        .unwrap();
    assert!(matches!(store.begin_write(), Err(ref err) if Store::is_raw_writer_contention(err)));

    // An awaiting CoW writer blocks until BOTH OverlayWriteGuards finish, without deadlocking
    // even when g1/g2 trigger a hard-threshold flush into the tree!
    let store_cow = store.clone();
    let cow_started = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let cow_finished = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let cow_started_bg = cow_started.clone();
    let cow_finished_bg = cow_finished.clone();
    let cow_handle = thread::spawn(move || {
        cow_started_bg.store(true, std::sync::atomic::Ordering::Release);
        store_cow
            .transaction_wait(std::time::Duration::from_secs(5), |tx| {
                // Must observe both overlay commits already flushed into the CoW base tree!
                assert_eq!(tx.get(b"ov/1")?.unwrap().as_slice(), &[0x11; 1500]);
                assert_eq!(tx.get(b"ov/2")?.unwrap().as_slice(), &[0x22; 1500]);
                tx.put(b"cow/after", b"ok")
            })
            .unwrap();
        cow_finished_bg.store(true, std::sync::atomic::Ordering::Release);
    });

    while !cow_started.load(std::sync::atomic::Ordering::Acquire) {
        thread::yield_now();
    }
    thread::sleep(std::time::Duration::from_millis(15));
    assert!(!cow_finished.load(std::sync::atomic::Ordering::Acquire));

    // A brand-new overlay session queues behind the waiting CoW writer and times out if bounded.
    assert!(matches!(
        store.begin_overlay_write_wait(std::time::Duration::from_millis(20)),
        Err(ref err) if Store::is_raw_writer_contention(err)
    ));

    // Existing guards commit via commit_kv_ops_with_guard / commit_kv_ops without starving or
    // deadlocking on the hard-threshold flush!
    store
        .commit_kv_ops_with_guard(
            &g1,
            &[KvOp::Put(b"ov/1", &[0x11; 1500])],
            DEFAULT_KV_COMMIT_TIMEOUT,
        )
        .unwrap();
    drop(g1);
    assert!(!cow_finished.load(std::sync::atomic::Ordering::Acquire));

    g2.commit_kv_ops(
        &[KvOp::Put(b"ov/2", &[0x22; 1500])],
        DEFAULT_KV_COMMIT_TIMEOUT,
    )
    .unwrap();
    cow_handle.join().unwrap();
    assert!(cow_finished.load(std::sync::atomic::Ordering::Acquire));

    // While an external CoW Transaction is open, overlay sessions cannot enter.
    let tx = store
        .begin_write_wait(std::time::Duration::from_secs(2))
        .unwrap();
    assert!(matches!(
        store.begin_overlay_write_wait(std::time::Duration::from_millis(20)),
        Err(ref err) if Store::is_raw_writer_contention(err)
    ));
    tx.abort().unwrap();

    assert_eq!(store.get(b"cow/after").unwrap().unwrap().as_slice(), b"ok");
}
