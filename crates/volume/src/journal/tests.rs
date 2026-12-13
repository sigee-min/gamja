#![allow(clippy::disallowed_types, clippy::disallowed_methods)]
use super::*;
use crate::{
    Limits,
    device::{FaultAction, FaultInjection},
    test_support::{create_store, open_store},
};
use std::{
    borrow::Cow,
    fs,
    path::Path,
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

pub(super) fn approve_store(store: &Store) {
    let backings = store
        .stable_backing_ids()
        .expect("inspect backing ids")
        .expect("image store has stable backing id");
    store
        .approve_backings(&backings)
        .expect("approve store backings");
}

pub(super) fn create_pool(root: &Path) -> Arc<Store> {
    let store = create_store(root, "pool", 64 << 20, Limits::default());
    approve_store(&store);
    store
}

pub(super) fn reopen_pool(root: &Path) -> Arc<Store> {
    let store = open_store(root, "pool", Limits::default());
    approve_store(&store);
    store
}

fn assert_only_pool_image(dir: &Path) -> Result<()> {
    let mut entries = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        entries.push(entry.file_name().to_string_lossy().into_owned());
    }
    assert_eq!(
        entries,
        vec!["pool".to_owned()],
        "expected only self-contained pool image with 0 external journal/WAL files"
    );
    Ok(())
}

#[test]
fn embedded_binding_slot_validation_and_zero_external_files() -> Result<()> {
    {
        let dir = tempfile::tempdir()?;
        let store = create_pool(dir.path());
        let container = Arc::clone(store.block_container());
        let before = store.generation()?;
        for unsupported in [2u16, DEVICES as u16] {
            assert!(matches!(
                Shard::create_embedded(&container, store.clone(), unsupported),
                Err(Error::InvalidArgument(_))
            ));
            assert!(!Shard::has_binding(&store, unsupported)?);
        }
        assert_eq!(store.generation()?, before);
        assert_only_pool_image(dir.path())?;
    }

    const SHARDS: [u16; 2] = [0, 1];
    const ROOT_PATH: &[u8] = b"test/journal-pair/path";
    let bind =
        |tx: &mut Transaction<'_>, instance: u128| tx.put(ROOT_PATH, &instance.to_be_bytes());
    let measured = tempfile::tempdir()?;
    let store = create_pool(measured.path());
    let container = Arc::clone(store.block_container());
    let before = store.generation()?;
    assert!(matches!(
        Shard::create_embedded_pair_with_binding(&container, store.clone(), SHARDS, |tx, inst| {
            bind(tx, inst)?;
            Err(Error::Conflict("injected before binding".into()))
        }),
        Err(Error::Conflict(_))
    ));
    assert!(
        store.generation()? == before
            && SHARDS
                .iter()
                .all(|&s| !Shard::has_binding(&store, s).unwrap())
            && store.get(ROOT_PATH)?.is_none()
    );
    {
        let mut tx = store.begin_write()?;
        tx.inject_fault(None)?;
        tx.abort()?;
    }
    let both = Shard::create_embedded_pair_with_binding(&container, store.clone(), SHARDS, bind)?;
    assert!(store.generation()? == before + 1 && both.iter().all(|s| !s.has_pending().unwrap()));
    let events = store.inner.group.lock().unwrap().io_events();
    assert!(events > 4);

    for (event, action, ambiguous, durable) in [
        (events - 3, FaultAction::FailAfter, false, false),
        (events - 2, FaultAction::FailBefore, true, false),
        (events, FaultAction::FailAfter, true, true),
    ] {
        let root = tempfile::tempdir()?;
        let store = create_pool(root.path());
        let container = Arc::clone(store.block_container());
        {
            let mut tx = store.begin_write()?;
            tx.inject_fault(Some(FaultInjection { event, action }))?;
            tx.abort()?;
        }
        let mut unknown = None;
        let result = Shard::create_embedded_pair_with_binding(
            &container,
            store.clone(),
            SHARDS,
            |tx, inst| {
                unknown = Some(inst);
                bind(tx, inst)
            },
        );
        assert!(if ambiguous {
            matches!(result, Err(Error::OutcomeUnknown(_)))
        } else {
            matches!(result, Err(Error::Io(_)))
        });
        let unknown = unknown.unwrap();
        assert!(SHARDS.iter().all(|&id| {
            store.inner.journal.segments[usize::from(id)]
                .get()
                .is_none()
        }));
        drop(store);
        drop(container);

        let store = reopen_pool(root.path());
        let container = Arc::clone(store.block_container());
        for id in SHARDS {
            assert_eq!(Shard::has_binding(&store, id)?, durable);
        }
        if durable {
            assert_eq!(
                store.get(ROOT_PATH)?.as_deref(),
                Some(unknown.to_be_bytes().as_slice())
            );
            for id in SHARDS {
                assert!(!Shard::open_embedded(&container, store.clone(), id, true)?.has_pending()?);
            }
        } else {
            assert!(store.get(ROOT_PATH)?.is_none());
            let both =
                Shard::create_embedded_pair_with_binding(&container, store.clone(), SHARDS, bind)?;
            assert!(
                both.iter().all(|s| !s.has_pending().unwrap())
                    && store.get(ROOT_PATH)?.as_deref() != Some(unknown.to_be_bytes().as_slice())
            );
        }
    }
    Ok(())
}

#[test]
fn journal_queue_stats_are_shared_while_commit_queue_stats_are_store_local() -> Result<()> {
    use model::io::{Class, with_class};

    let dir = tempfile::tempdir()?;
    let first = create_store(dir.path(), "first", 64 << 20, Limits::default());
    let second = create_store(dir.path(), "second", 64 << 20, Limits::default());
    approve_store(&first);
    approve_store(&second);

    let node = first.create_node_journal_admission(1, Duration::from_secs(2))?;
    first.attach_node_journal_admission(node.clone())?;
    second.attach_node_journal_admission(node)?;
    let first_commit = first.commit_queue_stats();
    let second_commit = second.commit_queue_stats();

    let first_slot = with_class(Class::S3, || first.admit_journal())?;
    let second_slot = with_class(Class::Block, || second.admit_journal())?;
    thread::scope(|scope| -> Result<()> {
        let pending = scope.spawn(|| with_class(Class::Nfs, || first.admit_journal()));
        let deadline = Instant::now() + Duration::from_secs(1);
        let waiting = loop {
            let stats = second.journal_queue_stats();
            if stats.waiting == 1 {
                break stats;
            }
            assert!(Instant::now() < deadline, "journal waiter did not register");
            thread::yield_now();
        };
        assert_eq!(waiting, first.journal_queue_stats());
        assert_eq!(waiting.classes[Class::Nfs as usize].waiting, 1);
        drop(first_slot);
        drop(pending.join().unwrap()?);
        Ok(())
    })?;
    drop(second_slot);

    let journal = second.journal_queue_stats();
    assert_eq!(journal, first.journal_queue_stats());
    assert!(journal.enabled);
    assert_eq!((journal.waiting, journal.peak_waiting), (0, 1));
    assert_eq!(journal.classes[Class::S3 as usize].started, 1);
    assert_eq!(journal.classes[Class::Block as usize].started, 1);
    let nfs = journal.classes[Class::Nfs as usize];
    assert_eq!((nfs.queued, nfs.started), (1, 1));
    assert_eq!(first.commit_queue_stats(), first_commit);
    assert_eq!(second.commit_queue_stats(), second_commit);

    with_class(Class::Control, || first.begin_write()?.abort())?;
    let control = Class::Control as usize;
    assert_eq!(
        first.commit_queue_stats().classes[control].started,
        first_commit.classes[control].started + 1
    );
    assert_eq!(second.commit_queue_stats(), second_commit);
    assert_eq!(first.journal_queue_stats(), journal);
    assert_eq!(second.journal_queue_stats(), journal);
    Ok(())
}

#[test]
fn journal_admission_borrowing_fairness_drain_and_fence_survival() -> Result<()> {
    use model::io::{Class, with_class};
    {
        let dir = tempfile::tempdir()?;
        let store = create_pool(dir.path());
        let (first, second) = (store.admit_journal()?, store.admit_journal()?);
        assert_eq!(
            store.wait_for_local_journal_capacity(Duration::from_millis(1))?,
            Some(false)
        );
        thread::scope(|scope| -> Result<()> {
            let waiter =
                scope.spawn(|| store.wait_for_local_journal_capacity(Duration::from_secs(2)));
            let start = Instant::now();
            while store.activity().journal_waiters == 0 {
                assert!(start.elapsed() < Duration::from_secs(1));
                thread::yield_now();
            }
            drop(first);
            assert_eq!(waiter.join().unwrap()?, Some(true));
            Ok(())
        })?;
        drop(second);

        let file = tempfile::tempdir()?;
        let block = create_pool(file.path());
        assert!(block.limit_journal_slots(3).is_err());
        block.limit_journal_slots(1)?;
        let only = block.admit(Kind::Journal)?;
        assert!(matches!(
            block.admit(Kind::Journal),
            Err(Error::ResourceExhausted(_))
        ));
        drop(only);

        let node = store.create_node_journal_admission(0, Duration::ZERO)?;
        block.attach_node_journal_admission(node.clone())?;
        store.attach_node_journal_admission(node.clone())?;
        assert!(
            store.attach_node_journal_admission(node).is_err()
                && store
                    .wait_for_local_journal_capacity(Duration::from_millis(1))?
                    .is_none()
        );
        let (a, b) = (store.admit(Kind::Journal)?, store.admit(Kind::Journal)?);
        assert!(block.admit(Kind::Journal).is_err());
        drop(b);
        let b = block.admit(Kind::Journal)?;
        assert!(store.admit(Kind::Journal).is_err());
        drop((a, b));
    }

    {
        let (first_dir, second_dir) = (tempfile::tempdir()?, tempfile::tempdir()?);
        let (first, second) = (
            create_pool(first_dir.path()),
            create_pool(second_dir.path()),
        );
        let node = first.create_node_journal_admission(4, Duration::from_secs(2))?;
        first.attach_node_journal_admission(node.clone())?;
        second.attach_node_journal_admission(node)?;
        let (retiring, active, before_wait) = (
            first.admit(Kind::Journal)?,
            second.admit(Kind::Journal)?,
            second.budget_stats().used_bytes,
        );
        thread::scope(|scope| -> Result<()> {
            let next = scope.spawn(|| second.admit(Kind::Journal));
            let deadline = Instant::now() + Duration::from_secs(1);
            while second.activity().journal_waiters != 1 {
                assert!(Instant::now() < deadline);
                thread::yield_now();
            }
            let mut tx = first.begin_write()?;
            tx.inject_fault(Some(FaultInjection {
                event: 1,
                action: FaultAction::FailBefore,
            }))?;
            tx.put(b"fenced owner", b"unpublished")?;
            assert!(
                tx.commit().is_err()
                    && first.is_fenced()
                    && matches!(first.admit(Kind::Journal), Err(Error::OutcomeUnknown(_)))
            );
            drop(retiring);
            let admitted = next.join().unwrap()?;
            assert_eq!(second.budget_stats().used_bytes, before_wait);
            drop((admitted, active));
            Ok(())
        })?;
        second.drain(Duration::from_secs(1))?;
    }

    {
        let dir = tempfile::tempdir()?;
        let store = create_store(
            dir.path(),
            "pool",
            64 << 20,
            Limits {
                max_write_waiters: 2,
                ..Limits::default()
            },
        );
        approve_store(&store);
        let shard = Shard::create_embedded(store.block_container(), store.clone(), 0)?;
        let queue = store.create_node_journal_admission(2, Duration::from_secs(2))?;
        store.attach_node_journal_admission(queue)?;

        let (first, second) = (
            with_class(Class::S3, || store.admit(Kind::Journal))?,
            with_class(Class::S3, || store.admit(Kind::Journal))?,
        );
        thread::scope(|scope| -> Result<()> {
            let (out, received) = mpsc::channel();
            let workers: Vec<_> = [(1, Class::S3), (2, Class::Block)]
                .into_iter()
                .map(|(waiting, class)| {
                    let (out, ws) = (out.clone(), store.clone());
                    let h = scope.spawn(move || {
                        out.send((class, with_class(class, || ws.admit(Kind::Journal))))
                            .unwrap()
                    });
                    let until = Instant::now() + Duration::from_secs(1);
                    while store.activity().journal_waiters != waiting {
                        assert!(Instant::now() < until);
                        thread::yield_now();
                    }
                    h
                })
                .collect();
            let cow = store.begin_write()?;
            assert!(
                matches!(store.begin_write_wait(Duration::from_secs(1)), Err(Error::ResourceExhausted(ref r)) if r == "raw writer waiter limit reached")
            );
            cow.abort()?;
            store.transaction(|tx| tx.put(b"independent writer", b"value"))?;
            drop(first);
            let (c1, p1) = received.recv_timeout(Duration::from_secs(1)).unwrap();
            assert_eq!(c1, Class::Block);
            drop(p1?);
            let (c2, p2) = received.recv_timeout(Duration::from_secs(1)).unwrap();
            assert_eq!(c2, Class::S3);
            drop((p2?, second));
            for w in workers {
                w.join().unwrap();
            }
            assert_eq!(store.journal_queue_stats().peak_waiting, 2);
            Ok(())
        })?;

        thread::scope(|scope| -> Result<()> {
            let (first, second) = (store.admit(Kind::Journal)?, store.admit(Kind::Journal)?);
            let waiting = scope.spawn(|| shard.append(b"must not appear").map(|_| ()));
            let deadline = Instant::now() + Duration::from_secs(3);
            while store.activity().journal_waiters == 0 {
                assert!(Instant::now() < deadline);
                thread::yield_now();
            }
            shard.fence();
            drop(first);
            assert!(matches!(
                waiting.join().unwrap(),
                Err(Error::OutcomeUnknown(_))
            ));
            drop(second);
            assert_only_pool_image(dir.path())?;
            Ok(())
        })?;

        let (first, second) = (store.admit(Kind::Journal)?, store.admit(Kind::Journal)?);
        thread::scope(|scope| -> Result<()> {
            let waiter = scope.spawn(|| store.admit(Kind::Journal));
            let until = Instant::now() + Duration::from_secs(1);
            while store.activity().journal_waiters == 0 {
                assert!(Instant::now() < until);
                thread::yield_now();
            }
            let drain = scope.spawn(|| store.drain(Duration::from_secs(1)));
            assert!(
                matches!(waiter.join().unwrap(), Err(Error::ResourceExhausted(ref r)) if r == "raw store is draining")
                    && !drain.is_finished()
            );
            drop((first, second));
            drain.join().unwrap()?;
            Ok(())
        })?;
        assert!(store.admit(Kind::Journal).is_err());
    }

    let dir = tempfile::tempdir()?;
    let store = create_pool(dir.path());
    store.attach_node_journal_admission(
        store.create_node_journal_admission(2, Duration::from_millis(20))?,
    )?;
    let (first, second) = (store.admit(Kind::Journal)?, store.admit(Kind::Journal)?);
    let bytes = store.budget_stats().used_bytes;
    assert!(
        matches!(store.admit(Kind::Journal), Err(Error::ResourceExhausted(ref r)) if r == "journal append wait timed out")
            && store.budget_stats().used_bytes == bytes
    );
    drop((first, second));
    Ok(())
}

#[test]
fn independent_shards_payload_hashing_and_proof_coalescing_checks() -> Result<()> {
    {
        let dir = tempfile::tempdir()?;
        let store = create_pool(dir.path());
        let container = store.block_container();
        let a = Shard::create_embedded(container, store.clone(), 0)?;
        let b = Arc::new(Shard::create_embedded(container, store.clone(), 1)?);
        let generation = store.generation()?;
        let tx = store.begin_write()?;
        let held = a.append(b"still preparing")?;
        let (out, done) = mpsc::channel();
        let worker = thread::spawn({
            let active = b.clone();
            move || {
                out.send(
                    active
                        .append(&vec![5; 1 << 20])
                        .unwrap()
                        .publish(b"object b")
                        .unwrap(),
                )
                .unwrap()
            }
        });
        let result = done.recv_timeout(Duration::from_secs(3));
        drop(held);
        tx.abort()?;
        worker.join().unwrap();
        let published = result.expect("shard publication waited for independent writer");
        assert_eq!(
            (
                published.sequence(),
                published.payload_bytes(),
                store.generation()?
            ),
            (1, 1 << 20, generation)
        );
        let mut read = vec![0; 1 << 20];
        b.read_payload(published.extent(), &mut read)?;
        assert!(
            read.iter().all(|&v| v == 5)
                && store.budget_stats().peak_bytes <= store.limits().memory_bytes
        );
    }

    {
        let (dir, dir2) = (tempfile::tempdir()?, tempfile::tempdir()?);
        let (store, store2) = (create_pool(dir.path()), create_pool(dir2.path()));
        let first = Shard::create_embedded(store.block_container(), store.clone(), 0)?;
        let preparing = Shard::create_embedded(store.block_container(), store.clone(), 1)?;
        let independent = Shard::create_embedded(store2.block_container(), store2.clone(), 0)?;
        let node = store.create_node_journal_admission(0, Duration::ZERO)?;
        store.attach_node_journal_admission(node.clone())?;
        store2.attach_node_journal_admission(node)?;
        let signaled = AtomicBool::new(false);
        let ((entered, hashing), (resume, released)) = (mpsc::channel(), mpsc::channel());
        let released = Mutex::new(released);
        thread::scope(|scope| -> Result<()> {
            let held = first.append(b"held append")?;
            let worker = scope.spawn(|| {
                let body = b"data to hash".as_slice();
                let parts = std::iter::once_with(|| {
                    if !signaled.swap(true, Ordering::Relaxed) {
                        entered.send(()).unwrap();
                        released
                            .lock()
                            .unwrap()
                            .recv_timeout(Duration::from_secs(3))
                            .unwrap();
                    }
                    body
                });
                preparing
                    .append_parts_checked(parts, body.len() as u64)?
                    .publish(b"prepared")
            });
            hashing.recv_timeout(Duration::from_secs(2)).unwrap();
            let slots_during_hash = store.activity().journal_appends;
            let other = independent
                .append(b"available slot")
                .and_then(|a| a.publish(b"independent"));
            resume.send(()).unwrap();
            drop(held);
            let prepared = worker.join().unwrap()?;
            assert_eq!(
                (slots_during_hash, other?.sequence(), prepared.sequence()),
                (1, 1, 1)
            );
            Ok(())
        })?;
    }

    let dir = tempfile::tempdir()?;
    let store = create_pool(dir.path());
    let mut shard = Shard::create_embedded(store.block_container(), store.clone(), 0)?;
    let prior = shard.append(&[])?.publish(b"first")?;
    let newest = shard.append(&[])?.publish(b"second")?;
    let sequence = newest.sequence();
    for (transfer, operations) in [(2 * PAGE_BYTES, 1), (PAGE_BYTES, 2)] {
        shard.io.log.isolate_queue_for_test(transfer)?;
        assert_eq!(shard.record(sequence, 0)?.unwrap().mutation(), b"second");
        let reads = shard.io.log.queue_stats().unwrap().by_op[crate::device::IoOp::Read as usize];
        assert_eq!(
            (reads.operations, reads.completed_bytes),
            (operations, 2 * HEADER)
        );
    }
    let [_, second] = offsets(sequence);
    let first_record = shard.record(prior.sequence(), 0)?.unwrap();
    let mut different = shard.record(sequence, 0)?.unwrap();
    shard.io.log.write_all_at(&first_record.encode()?, second)?;
    assert_eq!(
        shard
            .record(sequence, prior.sequence())?
            .unwrap()
            .mutation(),
        b"second"
    );
    different.mutation.to_mut()[0] ^= 1;
    shard.io.log.write_all_at(&different.encode()?, second)?;
    assert!(
        matches!(shard.record(sequence, prior.sequence()), Err(Error::Corruption(m)) if m == "conflicting journal approval copies")
    );
    let log_window = shard.io.log.window().expect("embedded log window");
    let raw_pos = log_window.0 + second;
    shard.io.log.write_all_at(&[0xEE; PAGE_BYTES], second)?;
    shard
        .io
        .log
        .write_all_at(&[0xEE; PAGE_BYTES], offsets(sequence)[0])?;
    assert!(matches!(
        shard.record(sequence, prior.sequence()),
        Err(Error::Corruption(_))
    ));
    let _ = raw_pos;
    assert_only_pool_image(dir.path())?;
    Ok(())
}

#[test]
fn ring_recovery_torn_pages_gaps_rotation_and_empty_append_cut() -> Result<()> {
    {
        let dir = tempfile::tempdir()?;
        let store = create_pool(dir.path());
        let shard = Shard::create_embedded(store.block_container(), store.clone(), 0)?;
        assert!(matches!(
            Shard::create_embedded(store.block_container(), store.clone(), 0),
            Err(Error::Conflict(_))
        ));
        let first = shard.append(b"published")?.publish(b"m1")?;
        let extent = first.extent();
        drop(first);
        let unfinished = shard.append(b"durable orphan")?;
        drop(unfinished);
        shard.io.log.write_all_at(b"torn", offsets(1)[0])?;
        shard.io.log.sync_data()?;
        drop((shard, store));

        let store = reopen_pool(dir.path());
        let shard = Shard::open_embedded(store.block_container(), store.clone(), 0, true)?;
        let mut read = [0; 9];
        shard.read_payload(extent, &mut read)?;
        assert_eq!(&read, b"published");
        shard.append(b"second")?.publish(b"m2")?;
        for off in offsets(1) {
            shard.io.log.write_all_at(&[0; PAGE_BYTES], off)?;
        }
        shard.io.log.sync_data()?;
        drop(shard);
        drop(store);
        let reopened = reopen_pool(dir.path());
        assert!(matches!(
            Shard::open_embedded(reopened.block_container(), reopened.clone(), 0, true),
            Err(Error::Corruption(_))
        ));

        let dir2 = tempfile::tempdir()?;
        let store2 = create_pool(dir2.path());
        let shard2 = Shard::create_embedded(store2.block_container(), store2.clone(), 0)?;
        let published2 = shard2.append(b"published")?.publish(b"m")?;
        let pay_off = shard2.io.segments.file_offset(published2.extent().offset);
        shard2
            .io
            .segments
            .append_file(0)?
            .write_all_at(b"CORRUPT!!", pay_off)?;
        shard2.io.segments.append_file(0)?.sync_data()?;
        drop((published2, shard2, store2));
        let reopened2 = reopen_pool(dir2.path());
        assert!(matches!(
            Shard::open_embedded(reopened2.block_container(), reopened2.clone(), 0, true),
            Err(Error::Corruption(_))
        ));
        assert_only_pool_image(dir.path())?;
    }

    {
        let dir = tempfile::tempdir()?;
        let store = create_pool(dir.path());
        let shard = Shard::create_embedded(store.block_container(), store.clone(), 0)?;
        assert_eq!(&page_at(&shard.io.log, 0)?[..8], LOG_MAGIC);
        let (small, large) = (vec![7; 64], vec![8; MAX_MUTATION_BYTES]);
        shard.append(b"first")?.publish(&small)?;
        shard.append(b"second")?.publish(&large)?;
        shard
            .io
            .log
            .write_all_at(&[0xFD; PAGE_BYTES], offsets(1)[0])?;
        shard
            .io
            .log
            .write_all_at(&[0xFD; PAGE_BYTES], offsets(2)[1])?;
        shard.io.log.sync_all()?;
        drop(shard.append(b"unapproved")?);
        drop((shard, store));

        let store = reopen_pool(dir.path());
        let shard = Shard::open_embedded(store.block_container(), store.clone(), 0, true)?;
        assert!(
            shard.state()?.committed.sequence == 2
                && shard.record(2, 0)?.unwrap().mutation() == large
        );
        for _ in 2..SLOTS {
            shard.append(b"fill")?.publish(&small)?;
        }
        let (start, committed) = {
            let s = shard.state()?;
            (s.checkpointed, s.committed)
        };
        store.transaction(|tx| shard.stage_checkpoint_cursor(tx, start, committed))?;
        shard.state()?.checkpointed = committed;
        assert_eq!(
            shard.append(b"wrap")?.publish(&large)?.sequence(),
            SLOTS + 1
        );
        drop((shard, store));

        let store = reopen_pool(dir.path());
        let shard = Shard::open_embedded(store.block_container(), store.clone(), 0, true)?;
        assert!(
            shard.state()?.committed.sequence == SLOTS + 1
                && shard.record(SLOTS + 1, SLOTS)?.unwrap().mutation() == large
        );
        assert_only_pool_image(dir.path())?;
    }

    {
        let dir = tempfile::tempdir()?;
        let store = create_pool(dir.path());
        let shard = Shard::create_embedded(store.block_container(), store.clone(), 1)?;
        let cap = shard.io.segments.capacity();
        let data = vec![43; 512 * 1024];
        let mut last = None;
        for _ in 0..(cap / data.len() as u64) {
            let entry = shard.append(&data)?.publish(b"object")?;
            last = Some(shard.segment_address(entry.extent(), 0, data.len())?);
        }
        let last = last.unwrap();
        assert!(matches!(
            shard.append(&data),
            Err(Error::ResourceExhausted(_))
        ));
        drop((shard, store));

        let store = reopen_pool(dir.path());
        let shard = Shard::open_embedded(store.block_container(), store.clone(), 1, true)?;
        let mut out = vec![0; data.len()];
        store.snapshot()?.read_bytes(last, &mut out)?;
        assert_eq!(out, data);
        let (start, committed) = {
            let s = shard.state()?;
            (s.checkpointed, s.committed)
        };
        store.transaction(|tx| shard.stage_checkpoint_cursor(tx, start, committed))?;
        shard.state()?.checkpointed = committed;
        shard.io.segments.reclaim(&mut |_| Ok(false))?;
        let entry = shard.append(&data)?.publish(b"resumed")?;
        let addr = shard.segment_address(entry.extent(), 0, data.len())?;
        assert_eq!((addr.segment, u64::from(addr.offset)), (1, HEADER));
        assert_only_pool_image(dir.path())?;
    }

    let dir = tempfile::tempdir()?;
    let store = create_pool(dir.path());
    let shard = Shard::create_embedded(store.block_container(), store.clone(), 0)?;
    let cap = shard.io.segments.capacity();
    let first_record = shard.append(b"body")?.publish(b"old")?;
    store.transaction(|tx| {
        shard.identity.put_cursor(
            tx,
            Cursor {
                sequence: first_record.sequence(),
                tail: HEADER + cap,
            },
        )
    })?;
    drop((first_record, shard, store));

    let store = reopen_pool(dir.path());
    let shard = Shard::open_embedded(store.block_container(), store.clone(), 0, true)?;
    let empty = shard.append(&[])?.publish(b"admin")?;
    assert_eq!((empty.sequence(), empty.payload_bytes()), (2, 0));
    shard.io.log.write_all_at(b"torn", offsets(2)[0])?;
    shard.io.log.sync_data()?;
    drop((empty, shard, store));

    let store = reopen_pool(dir.path());
    let shard = Shard::open_embedded(store.block_container(), store.clone(), 0, true)?;
    let tail = HEADER + cap;
    assert_eq!(shard.state()?.committed.tail, tail);
    shard.io.segments.reclaim(&mut |_| Ok(false))?;
    let data = shard.append(b"data")?.publish(b"next")?;
    assert_eq!(data.extent().offset, tail);
    assert_only_pool_image(dir.path())?;
    Ok(())
}

#[test]
fn fused_publish_survives_unavailable_fsync_and_recovers_cancelled_proof() -> Result<()> {
    check_cancelled_write(1, "fused_proof_dsync")
}

#[test]
fn cancelled_payload_fences_until_reopen() -> Result<()> {
    check_cancelled_write(0, "fused_payload_dsync")
}

fn check_cancelled_write(index: usize, operation: &str) -> Result<()> {
    use rustix::io::Errno;
    check_failed_write(index, operation, Errno::CANCELED, None)?;
    check_failed_write(index, operation, Errno::CANCELED, Some(Errno::IO))?;
    check_failed_write(index, operation, Errno::IO, None)
}

fn check_failed_write(
    index: usize,
    operation: &str,
    completion: rustix::io::Errno,
    wait_error: Option<rustix::io::Errno>,
) -> Result<()> {
    use crate::device::{
        DirectOp,
        direct_io::{BatchFailure, FAIL_AT},
    };
    use rustix::io::Errno;

    let dir = tempfile::tempdir()?;
    let store = create_pool(dir.path());
    let mut shard = Shard::create_embedded(store.block_container(), store.clone(), 0)?;
    shard.io.log.isolate_queue_for_test(16 * PAGE_BYTES)?;
    let publish = |shard: &Shard, bytes: &[u8]| {
        let mut mutation = *b"put";
        shard.publish_batch(
            &mut [BatchPayload {
                encoded: &mut mutation,
                descriptor: &[],
                frames: &[bytes],
            }],
            |_| Ok(()),
        )
    };

    // The former WRITE -> FSYNC -> WRITE -> FSYNC chain would receive
    // ECANCELED at its first barrier even after writing the entire payload.
    FAIL_AT.set(Some(BatchFailure {
        select: |ops| {
            ops.iter()
                .position(|op| matches!(op, DirectOp::Fsync { .. }))
        },
        completion: Errno::CANCELED,
        wait_error: None,
    }));
    for (seq, bytes) in [(1, b"docs".as_slice()), (2, b"runbook".as_slice())] {
        let published = publish(&shard, bytes)?;
        assert_eq!(published[0].sequence(), seq);
        shard.healthy()?;
        assert!(shard.sync.first_failure.get().is_none());
    }
    assert_eq!(
        shard.io.log.queue_stats().unwrap().by_op[crate::device::IoOp::DurableWrite as usize]
            .operations,
        2
    );
    // Cancellation of either durable write must still fence, with no
    // replay of the failed mutation and no further work on the old owner.
    FAIL_AT.set(Some(BatchFailure {
        select: match index {
            0 => |ops| fused_pair(ops).then_some(0),
            _ => |ops| fused_pair(ops).then_some(1),
        },
        completion,
        wait_error,
    }));
    fn fused_pair(ops: &[DirectOp<'_>]) -> bool {
        matches!(
            ops,
            [
                DirectOp::DurableWrite { link: true, .. },
                DirectOp::DurableWrite { link: false, .. },
            ]
        )
    }
    let capture = model::log::LogCapture::new(model::log::LogLevel::Error);
    let result = publish(&shard, b"private-payload");
    FAIL_AT.set(None);
    let Err(error) = result else {
        panic!("failed write acknowledged")
    };
    if index == 0 {
        assert!(matches!(error, Error::Io(_)));
    } else {
        assert!(matches!(error, Error::OutcomeUnknown(_)));
    }
    if let Some(wait) = wait_error {
        let cancelled = -Errno::CANCELED.raw_os_error();
        let payload = if index == 0 {
            cancelled
        } else {
            PAGE_BYTES as i32
        };
        let message = error.to_string();
        assert!(
            message.contains(&std::io::Error::from(wait).to_string()),
            "{message}"
        );
        assert!(
            message.contains(&format!("cqes=[{payload}, {cancelled}]")),
            "{message}"
        );
        assert!(message.contains(operation), "{message}");
        let logs = capture.snapshot();
        assert!(
            logs.lines().any(|line| {
                line.contains("io_uring_enter failed")
                    && line.contains(&format!("Some({})", wait.raw_os_error()))
                    && line.contains(&format!("[{payload}, {cancelled}]"))
                    && !line.contains("private-payload")
            }),
            "{logs}"
        );
    }
    assert!(shard.healthy().is_err());
    assert!(matches!(
        publish(&shard, b"blocked"),
        Err(Error::OutcomeUnknown(_))
    ));
    let failure = shard.sync.first_failure.get().unwrap();
    assert_eq!(failure.operation, operation);
    assert!(
        matches!(&failure.error, Error::Io(e) if e.raw_os_error() == Some(completion.raw_os_error()))
    );
    drop((shard, store));

    let store = reopen_pool(dir.path());
    let reopened = Shard::open_embedded(store.block_container(), store.clone(), 0, true)?;
    assert_eq!(reopened.state()?.committed.sequence, 2);
    assert!(reopened.record(3, 0)?.is_none());
    let mut data = [0; 7];
    reopened.read_payload(reopened.record(2, 0)?.unwrap().extent(), &mut data)?;
    assert_eq!(&data, b"runbook");
    assert_eq!(publish(&reopened, b"next")?[0].sequence(), 3);
    reopened.healthy()
}

#[test]
fn batch_publish_uses_single_proof_barrier_and_wraps_ring_cleanly() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = create_pool(dir.path());
    let mut shard = Shard::create_embedded(store.block_container(), store.clone(), 0)?;
    for _ in 0..SLOTS - 2 {
        shard.append(&[])?.publish(b"seed")?;
    }
    let (start, committed) = {
        let s = shard.state()?;
        (s.checkpointed, s.committed)
    };
    store.transaction(|tx| shard.stage_checkpoint_cursor(tx, start, committed))?;
    shard.state()?.checkpointed = committed;

    shard.io.log.isolate_queue_for_test(16 * PAGE_BYTES)?;
    let (mut m0, mut m1, mut m2, mut m3) = (*b"m0", *b"m1", *b"m2", *b"m3");
    let (b0, b2, b3) = ([1u8; 13], [2u8; PAGE_BYTES + 7], [3u8; 5]);
    let (f0, f2, f3) = ([b0.as_slice()], [b2.as_slice()], [b3.as_slice()]);
    let mut items = [
        BatchPayload {
            encoded: &mut m0,
            descriptor: &[],
            frames: &f0,
        },
        BatchPayload {
            encoded: &mut m1,
            descriptor: &[],
            frames: &[],
        },
        BatchPayload {
            encoded: &mut m2,
            descriptor: &[],
            frames: &f2,
        },
        BatchPayload {
            encoded: &mut m3,
            descriptor: &[],
            frames: &f3,
        },
    ];
    let published = shard.publish_batch(&mut items, |_| Ok(()))?;
    assert_eq!(published.len(), 4);
    for (idx, record) in published.iter().enumerate() {
        assert_eq!(
            (
                record.sequence(),
                record.batch_start(),
                record.batch_len(),
                record.extent().offset % HEADER
            ),
            (SLOTS - 1 + idx as u64, SLOTS - 1, 4, 0)
        );
    }
    let stats = shard.io.log.queue_stats().unwrap();
    assert_eq!(
        stats.by_op[crate::device::IoOp::Flush as usize].operations
            + stats.by_op[crate::device::IoOp::DurableWrite as usize].operations,
        1
    );
    drop((published, shard, store));

    let store = reopen_pool(dir.path());
    let reopened = Shard::open_embedded(store.block_container(), store.clone(), 0, true)?;
    assert_eq!(reopened.state()?.committed.sequence, SLOTS + 2);
    let (mut r0, mut r2, mut r3) = ([0u8; 13], [0u8; PAGE_BYTES + 7], [0u8; 5]);
    reopened.read_payload(
        reopened.record(SLOTS - 1, SLOTS - 2)?.unwrap().extent(),
        &mut r0,
    )?;
    assert_eq!(
        reopened.record(SLOTS, SLOTS - 2)?.unwrap().payload_bytes(),
        0
    );
    reopened.read_payload(
        reopened.record(SLOTS + 1, SLOTS - 2)?.unwrap().extent(),
        &mut r2,
    )?;
    reopened.read_payload(
        reopened.record(SLOTS + 2, SLOTS - 2)?.unwrap().extent(),
        &mut r3,
    )?;
    assert!((r0, r2, r3) == (b0, b2, b3));
    Ok(())
}

#[test]
fn torn_tail_batch_truncates_cleanly_while_mid_gap_fails_closed() -> Result<()> {
    for missing_seq in [2u64, 3, 4] {
        let dir = tempfile::tempdir()?;
        let store = create_pool(dir.path());
        let shard = Shard::create_embedded(store.block_container(), store.clone(), 0)?;
        let committed_tail = shard.append(b"committed-1")?.publish(b"c1")?.cut.tail;
        let (mut m2, mut m3, mut m4) = (*b"m2", *b"m3", *b"m4");
        let (f2, f3, f4) = (
            [b"pay2".as_slice()],
            [b"pay3".as_slice()],
            [b"pay4".as_slice()],
        );
        let mut batch = [
            BatchPayload {
                encoded: &mut m2,
                descriptor: &[],
                frames: &f2,
            },
            BatchPayload {
                encoded: &mut m3,
                descriptor: &[],
                frames: &f3,
            },
            BatchPayload {
                encoded: &mut m4,
                descriptor: &[],
                frames: &f4,
            },
        ];
        shard.publish_batch(&mut batch, |_| Ok(()))?;
        for off in offsets(missing_seq) {
            shard.io.log.write_all_at(&[0; PAGE_BYTES], off)?;
        }
        shard.io.log.sync_data()?;
        drop((shard, store));

        let store = reopen_pool(dir.path());
        let shard = Shard::open_embedded(store.block_container(), store.clone(), 0, true)?;
        let c = shard.state()?.committed;
        assert_eq!((c.sequence, c.tail), (1, committed_tail));
        assert_eq!(shard.append(b"fresh-2")?.publish(b"f2")?.sequence(), 2);
        drop((shard, store));
        let store = reopen_pool(dir.path());
        let shard = Shard::open_embedded(store.block_container(), store.clone(), 0, true)?;
        let seq = shard.state()?.committed.sequence;
        assert_eq!(
            (seq, shard.record(2, 0)?.unwrap().mutation()),
            (2, b"f2".as_slice())
        );
    }

    let dir = tempfile::tempdir()?;
    let store = create_pool(dir.path());
    let shard = Shard::create_embedded(store.block_container(), store.clone(), 0)?;
    let (mut m1, mut m2) = (*b"m1", *b"m2");
    let (f1, f2) = ([b"p1".as_slice()], [b"p2".as_slice()]);
    shard.publish_batch(
        &mut [
            BatchPayload {
                encoded: &mut m1,
                descriptor: &[],
                frames: &f1,
            },
            BatchPayload {
                encoded: &mut m2,
                descriptor: &[],
                frames: &f2,
            },
        ],
        |_| Ok(()),
    )?;
    shard.append(b"p3")?.publish(b"m3")?;
    for off in offsets(2) {
        shard.io.log.write_all_at(&[0; PAGE_BYTES], off)?;
    }
    shard.io.log.sync_data()?;
    drop((shard, store));
    let reopened = reopen_pool(dir.path());
    assert!(matches!(
        Shard::open_embedded(reopened.block_container(), reopened.clone(), 0, true),
        Err(Error::Corruption(_))
    ));
    Ok(())
}

#[test]
fn zero_copy_batch_commit_borrowed_write_and_owned_replay() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = create_pool(dir.path());
    let shard = Shard::create_embedded(store.block_container(), store.clone(), 0)?;
    let (mut m_a, mut m_b) = (*b"alpha-mutation-payload", *b"beta-mutation-payload");
    let (ptr_a, ptr_b) = (m_a.as_ptr(), m_b.as_ptr());
    let borrowed_a = RecordData {
        incarnation: shard.identity.incarnation,
        offset: HEADER,
        bytes: 0,
        payload_hash: *blake3::hash(b"").as_bytes(),
        mutation: Cow::Borrowed(&m_a),
        batch_start: 1,
        batch_len: 2,
        cut: format::Cursor {
            sequence: 1,
            tail: HEADER,
        },
    };
    let borrowed_b = RecordData {
        cut: format::Cursor {
            sequence: 2,
            tail: HEADER,
        },
        mutation: Cow::Borrowed(&m_b),
        ..borrowed_a
    };
    assert!(
        matches!(borrowed_a.mutation, Cow::Borrowed(_))
            && borrowed_a.mutation().as_ptr() == ptr_a
            && borrowed_b.mutation().as_ptr() == ptr_b
    );
    let decoded_a = Record::decode(&borrowed_a.encode()?, shard.identity)?.expect("valid record");
    assert!(
        matches!(decoded_a.mutation, Cow::Owned(_))
            && (
                decoded_a.mutation(),
                decoded_a.sequence(),
                decoded_a.batch_start(),
                decoded_a.batch_len()
            ) == (&m_a, 1, 1, 2)
    );

    let (p_a, p_b) = ([b"pay-alpha".as_slice()], [b"pay-beta".as_slice()]);
    let published = shard.publish_batch(
        &mut [
            BatchPayload {
                encoded: &mut m_a,
                descriptor: &[],
                frames: &p_a,
            },
            BatchPayload {
                encoded: &mut m_b,
                descriptor: &[],
                frames: &p_b,
            },
        ],
        |_| Ok(()),
    )?;
    assert_eq!(
        (
            published.len(),
            published[0].mutation(),
            published[1].mutation()
        ),
        (
            2,
            b"alpha-mutation-payload".as_slice(),
            b"beta-mutation-payload".as_slice()
        )
    );
    drop((published, shard, store));

    let store = reopen_pool(dir.path());
    let reopened = Shard::open_embedded(store.block_container(), store.clone(), 0, true)?;
    assert_eq!(reopened.state()?.committed.sequence, 2);
    let (r1, r2) = (
        reopened.record(1, 0)?.unwrap(),
        reopened.record(2, 0)?.unwrap(),
    );
    assert!(
        matches!(r1.mutation, Cow::Owned(_))
            && matches!(r2.mutation, Cow::Owned(_))
            && (r1.mutation(), r2.mutation())
                == (
                    b"alpha-mutation-payload".as_slice(),
                    b"beta-mutation-payload".as_slice()
                )
    );
    let (mut out_a, mut out_b) = ([0u8; 9], [0u8; 8]);
    reopened.read_payload(r1.extent(), &mut out_a)?;
    reopened.read_payload(r2.extent(), &mut out_b)?;
    assert!(&out_a == b"pay-alpha" && &out_b == b"pay-beta");
    Ok(())
}

#[test]
fn shard_state_and_writer_poison_fail_closed_with_fencing() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store1 = create_pool(dir.path());
    let shard1 = Arc::new(Shard::create_embedded(
        store1.block_container(),
        store1.clone(),
        0,
    )?);
    assert!(
        thread::spawn({
            let s = Arc::clone(&shard1);
            move || {
                let _g = s.sync.state.lock().unwrap();
                panic!("poison");
            }
        })
        .join()
        .is_err()
    );
    assert!(
        shard1.sync.state.is_poisoned()
            && matches!(shard1.has_pending(), Err(Error::OutcomeUnknown(_)))
            && shard1.sync.fenced.load(Ordering::Acquire)
    );
    assert!(
        matches!(shard1.healthy(), Err(Error::OutcomeUnknown(_)))
            && matches!(shard1.free_slots(), Err(Error::OutcomeUnknown(_)))
    );
    assert!(
        matches!(shard1.operation_id_at(0, 0), Err(Error::OutcomeUnknown(_)))
            && matches!(
                shard1.append(b"after").map(|_| ()),
                Err(Error::OutcomeUnknown(_))
            )
    );

    let dir2 = tempfile::tempdir()?;
    let store2 = create_pool(dir2.path());
    let shard2 = Arc::new(Shard::create_embedded(
        store2.block_container(),
        store2.clone(),
        0,
    )?);
    assert!(
        thread::spawn({
            let s = Arc::clone(&shard2);
            move || {
                let _g = s.sync.writer.lock().unwrap();
                panic!("poison");
            }
        })
        .join()
        .is_err()
    );
    assert!(
        shard2.sync.writer.is_poisoned()
            && matches!(
                shard2.append(b"after").map(|_| ()),
                Err(Error::OutcomeUnknown(_))
            )
            && shard2.sync.fenced.load(Ordering::Acquire)
    );
    assert!(matches!(shard2.healthy(), Err(Error::OutcomeUnknown(_))));
    Ok(())
}

fn read_lane_log_bytes(
    container: &crate::block_container::BlockContainer,
    lane: crate::block_container::RingLane,
) -> Result<Vec<u8>> {
    let bounds = container.layout().lane_bounds(lane);
    let log = container.file().with_window(bounds.offset, LOG_LENGTH)?;
    let mut bytes = vec![0u8; LOG_LENGTH as usize];
    log.read_exact_at(&mut bytes, 0)?;
    Ok(bytes)
}

#[test]
fn embedded_journal_rejects_missing_backing_approval_without_mutation() -> Result<()> {
    use crate::block_container::RingLane;

    let dir = tempfile::tempdir()?;
    let store = create_store(dir.path(), "unapproved", 64 << 20, Limits::default());
    let container = Arc::clone(store.block_container());
    let before_gen = store.generation()?;
    let lane0_before = read_lane_log_bytes(&container, RingLane::ApprovalLane0)?;
    let lane1_before = read_lane_log_bytes(&container, RingLane::ApprovalLane1)?;

    assert!(matches!(
        Shard::create_embedded(&container, store.clone(), 0),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        Shard::create_embedded_pair_with_binding(&container, store.clone(), [0, 1], |tx, inst| {
            tx.put(b"should-not-commit", &inst.to_be_bytes())
        }),
        Err(Error::Conflict(_))
    ));
    assert_eq!(
        read_lane_log_bytes(&container, RingLane::ApprovalLane0)?,
        lane0_before
    );
    assert_eq!(
        read_lane_log_bytes(&container, RingLane::ApprovalLane1)?,
        lane1_before
    );
    assert_eq!(store.generation()?, before_gen);
    assert!(!Shard::has_binding(&store, 0)?);
    assert!(!Shard::has_binding(&store, 1)?);
    assert!(store.get(b"should-not-commit")?.is_none());
    assert!(store.inner.journal.segments[0].get().is_none());
    assert!(store.inner.journal.segments[1].get().is_none());

    // Approve and create a valid embedded shard, then verify reopen also requires approval.
    approve_store(&store);
    let shard = Shard::create_embedded(&container, store.clone(), 0)?;
    let record = shard
        .append(b"approved-payload")?
        .publish(b"approved-mut")?;
    let extent = record.extent();
    drop((record, shard, container, store));

    let reopened = open_store(dir.path(), "unapproved", Limits::default());
    let reopened_container = Arc::clone(reopened.block_container());
    let reopened_gen = reopened.generation()?;
    let reopened_lane0_before = read_lane_log_bytes(&reopened_container, RingLane::ApprovalLane0)?;

    for repair in [false, true] {
        assert!(matches!(
            Shard::open_embedded(&reopened_container, reopened.clone(), 0, repair),
            Err(Error::Conflict(_))
        ));
    }
    assert_eq!(
        read_lane_log_bytes(&reopened_container, RingLane::ApprovalLane0)?,
        reopened_lane0_before
    );
    assert_eq!(reopened.generation()?, reopened_gen);
    assert!(reopened.inner.journal.segments[0].get().is_none());

    approve_store(&reopened);
    let opened = Shard::open_embedded(&reopened_container, reopened.clone(), 0, true)?;
    assert!(opened.has_pending()?);
    let mut payload = [0u8; 16];
    opened.read_payload(extent, &mut payload)?;
    assert_eq!(&payload, b"approved-payload");
    Ok(())
}

#[test]
fn embedded_journal_rejects_mismatched_container_and_succeeds_for_approved_container() -> Result<()>
{
    use crate::block_container::RingLane;

    let dir = tempfile::tempdir()?;
    let store_a = create_store(dir.path(), "pool-a", 64 << 20, Limits::default());
    approve_store(&store_a);
    let store_b = create_store(dir.path(), "pool-b", 64 << 20, Limits::default());
    let container_b = Arc::clone(store_b.block_container());

    let gen_a_before = store_a.generation()?;
    let lane0_b_before = read_lane_log_bytes(&container_b, RingLane::ApprovalLane0)?;
    let lane1_b_before = read_lane_log_bytes(&container_b, RingLane::ApprovalLane1)?;

    assert!(matches!(
        Shard::create_embedded(&container_b, store_a.clone(), 0),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        Shard::create_embedded_pair_with_binding(
            &container_b,
            store_a.clone(),
            [0, 1],
            |tx, inst| tx.put(b"mismatched-bind", &inst.to_be_bytes()),
        ),
        Err(Error::Conflict(_))
    ));
    assert_eq!(
        read_lane_log_bytes(&container_b, RingLane::ApprovalLane0)?,
        lane0_b_before
    );
    assert_eq!(
        read_lane_log_bytes(&container_b, RingLane::ApprovalLane1)?,
        lane1_b_before
    );
    assert_eq!(store_a.generation()?, gen_a_before);
    assert!(!Shard::has_binding(&store_a, 0)?);
    assert!(!Shard::has_binding(&store_a, 1)?);
    assert!(store_a.get(b"mismatched-bind")?.is_none());
    assert!(store_a.inner.journal.segments[0].get().is_none());
    assert!(store_a.inner.journal.segments[1].get().is_none());

    // Valid approved Store A container succeeds end-to-end.
    let shard_a = Shard::create_embedded(store_a.block_container(), store_a.clone(), 0)?;
    let published = shard_a.append(b"store-a-body")?.publish(b"store-a-mut")?;
    let extent = published.extent();
    drop((published, shard_a, store_a));

    let reopened_a = open_store(dir.path(), "pool-a", Limits::default());
    approve_store(&reopened_a);
    let lane0_b_before_open = read_lane_log_bytes(&container_b, RingLane::ApprovalLane0)?;

    for repair in [false, true] {
        assert!(matches!(
            Shard::open_embedded(&container_b, reopened_a.clone(), 0, repair),
            Err(Error::Conflict(_))
        ));
    }
    assert_eq!(
        read_lane_log_bytes(&container_b, RingLane::ApprovalLane0)?,
        lane0_b_before_open
    );
    assert!(reopened_a.inner.journal.segments[0].get().is_none());

    let reopened_shard_a =
        Shard::open_embedded(reopened_a.block_container(), reopened_a.clone(), 0, true)?;
    assert!(reopened_shard_a.has_pending()?);
    let mut recovered = [0u8; 12];
    reopened_shard_a.read_payload(extent, &mut recovered)?;
    assert_eq!(&recovered, b"store-a-body");
    Ok(())
}

fn checkpoint_shard(store: &Store, shard: &Shard) -> Result<()> {
    let (start, committed) = {
        let s = shard.state()?;
        (s.checkpointed, s.committed)
    };
    store.transaction(|tx| shard.stage_checkpoint_cursor(tx, start, committed))?;
    shard.state()?.checkpointed = committed;
    Ok(())
}

fn seed_complete_laps_and_trailing_partial_lap(
    root: &Path,
    complete_laps: u64,
    chunk: &[u8],
) -> Result<(u64, crate::Address)> {
    let store = create_pool(root);
    let shard = Shard::create_embedded(store.block_container(), store.clone(), 1)?;
    let cap = shard.io.segments.capacity();
    let chunk_len = chunk.len() as u64;
    let chunks_per_lap = cap / chunk_len;
    assert!(chunks_per_lap >= 2);

    for _ in 0..complete_laps {
        for _ in 0..chunks_per_lap {
            shard.append(chunk)?.publish(b"lap-chunk")?;
        }
        checkpoint_shard(&store, &shard)?;
        assert!(shard.io.segments.reclaim(&mut |_| Ok(false))? >= 1);
    }

    let trailing = shard.append(chunk)?.publish(b"trailing-partial")?;
    let trailing_addr = shard.segment_address(trailing.extent(), 0, chunk.len())?;
    assert_eq!(
        (trailing_addr.segment, u64::from(trailing_addr.offset)),
        (complete_laps, HEADER)
    );
    checkpoint_shard(&store, &shard)?;
    Ok((chunks_per_lap, trailing_addr))
}

#[test]
fn reclaim_single_pass_frees_complete_laps_and_unreferenced_trailing_partial_lap() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let chunk = vec![0x5a; 512 * 1024];
    let (chunks_per_lap, _) = seed_complete_laps_and_trailing_partial_lap(dir.path(), 2, &chunk)?;

    // Reopening resets `reclaimed_tail` to `HEADER` while `tail` sits in lap 2,
    // leaving 2 complete laps (0, 1) followed by an unreferenced trailing partial lap (2).
    let store = reopen_pool(dir.path());
    let shard = Shard::open_embedded(store.block_container(), store.clone(), 1, true)?;
    let mut seen = Vec::new();
    let reclaimed = shard.io.segments.reclaim(&mut |addr| {
        seen.push(addr.segment);
        Ok(false)
    })?;
    assert_eq!(seen, vec![0, 1, 2]);
    assert_eq!(reclaimed, 3);

    // A full ring capacity of subsequent appends must succeed without NEEDS_CHECKPOINT.
    for _ in 0..chunks_per_lap {
        shard.append(&chunk)?.publish(b"post-reclaim")?;
    }
    assert!(matches!(
        shard.append(&chunk),
        Err(Error::ResourceExhausted(msg)) if msg == Shard::NEEDS_CHECKPOINT
    ));
    Ok(())
}

#[test]
fn reclaim_stops_at_kept_trailing_or_intermediate_lap_boundary() -> Result<()> {
    let chunk = vec![0x6b; 512 * 1024];

    // Case 1: Complete laps (0, 1) are unreferenced, trailing partial lap (2) is kept.
    {
        let dir = tempfile::tempdir()?;
        let (chunks_per_lap, trailing_addr) =
            seed_complete_laps_and_trailing_partial_lap(dir.path(), 2, &chunk)?;

        let store = reopen_pool(dir.path());
        let shard = Shard::open_embedded(store.block_container(), store.clone(), 1, true)?;
        let mut seen = Vec::new();
        let reclaimed = shard.io.segments.reclaim(&mut |addr| {
            seen.push(addr.segment);
            Ok(addr.segment == 2)
        })?;
        assert_eq!(seen, vec![0, 1, 2]);
        assert_eq!(reclaimed, 2);

        // Only the remaining room in lap 2 (`chunks_per_lap - 1`) is available; wrapping
        // onto the kept trailing lap must stop with NEEDS_CHECKPOINT.
        for _ in 0..(chunks_per_lap - 1) {
            shard.append(&chunk)?.publish(b"fill-lap-2")?;
        }
        assert!(matches!(
            shard.append(&chunk),
            Err(Error::ResourceExhausted(msg)) if msg == Shard::NEEDS_CHECKPOINT
        ));

        let mut out = vec![0u8; chunk.len()];
        store.snapshot()?.read_bytes(trailing_addr, &mut out)?;
        assert_eq!(out, chunk);
    }

    // Case 2: An intermediate complete lap (1) is kept; reclamation stops before lap 2.
    {
        let dir = tempfile::tempdir()?;
        seed_complete_laps_and_trailing_partial_lap(dir.path(), 2, &chunk)?;

        let store = reopen_pool(dir.path());
        let shard = Shard::open_embedded(store.block_container(), store.clone(), 1, true)?;
        let mut seen = Vec::new();
        let reclaimed = shard.io.segments.reclaim(&mut |addr| {
            seen.push(addr.segment);
            Ok(addr.segment == 1)
        })?;
        assert_eq!(seen, vec![0, 1]);
        assert_eq!(reclaimed, 1);
    }

    Ok(())
}

fn spawn_bounded<T, F>(f: F) -> mpsc::Receiver<T>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx
}

#[test]
fn embedded_create_serializes_concurrent_duplicate_initialization() -> Result<()> {
    use crate::block_container::RingLane;
    use std::sync::atomic::AtomicUsize;

    let dir = tempfile::tempdir()?;
    let store = create_pool(dir.path());
    let container = Arc::clone(store.block_container());

    let prepare_calls = Arc::new(AtomicUsize::new(0));
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let (contended_tx, contended_rx) = mpsc::channel();
    let release_rx = Arc::new(Mutex::new(release_rx));
    let calls_hook = Arc::clone(&prepare_calls);
    store
        .inner
        .journal
        .set_init_after_prepare(Some(Arc::new(move |shard| {
            assert_eq!(shard, 0);
            if calls_hook.fetch_add(1, Ordering::SeqCst) == 0 {
                entered_tx.send(()).expect("signal after prepare");
                release_rx
                    .lock()
                    .expect("lock release receiver")
                    .recv()
                    .expect("wait for release");
            }
        })));
    store
        .inner
        .journal
        .set_init_lock_contended(Some(Arc::new(move |shard| {
            let _ = contended_tx.send(shard);
        })));

    let c_a = Arc::clone(&container);
    let s_a = Arc::clone(&store);
    let rx_a = spawn_bounded(move || Shard::create_embedded(&c_a, s_a, 0));

    // Wait until winner A has written lane 0 header + zeroed proof slots, before bind_prepared.
    entered_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("winner A reaches after_prepare");
    let lane0_winner = read_lane_log_bytes(&container, RingLane::ApprovalLane0)?;

    // Launch loser B while winner A is paused between prepare and bind_prepared,
    // and wait deterministically until loser B contends on init_locks[0].
    let b_finished = Arc::new(AtomicBool::new(false));
    let b_finished_flag = Arc::clone(&b_finished);
    let c_b = Arc::clone(&container);
    let s_b = Arc::clone(&store);
    let rx_b = spawn_bounded(move || {
        let res = Shard::create_embedded(&c_b, s_b, 0);
        b_finished_flag.store(true, Ordering::Release);
        res
    });

    let contended_shard = contended_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("loser B contends on shard 0 init lock");
    assert_eq!(contended_shard, 0);

    // Loser B must remain blocked on the per-shard init lock without preparing or mutating lane 0.
    assert!(
        !b_finished.load(Ordering::Acquire),
        "loser constructor must stay serialized until winner finishes binding"
    );
    assert_eq!(prepare_calls.load(Ordering::Acquire), 1);
    assert_eq!(
        read_lane_log_bytes(&container, RingLane::ApprovalLane0)?,
        lane0_winner
    );

    // Release winner A and verify outcomes with bounded completion.
    release_tx.send(()).expect("release winner A");
    let shard_a = rx_a
        .recv_timeout(Duration::from_secs(10))
        .expect("winner A completes")?;
    let res_b = rx_b
        .recv_timeout(Duration::from_secs(10))
        .expect("loser B completes");
    assert!(matches!(res_b, Err(Error::Conflict(_))));
    assert_eq!(prepare_calls.load(Ordering::Acquire), 1);
    assert_eq!(
        read_lane_log_bytes(&container, RingLane::ApprovalLane0)?,
        lane0_winner
    );

    // Publish a record on the winning shard and verify clean reopen after restart.
    let published = shard_a.append(b"winner-payload")?.publish(b"winner-mut")?;
    let extent = published.extent();
    drop((published, shard_a, container, store));

    let reopened = reopen_pool(dir.path());
    let reopened_shard =
        Shard::open_embedded(reopened.block_container(), reopened.clone(), 0, true)?;
    assert!(reopened_shard.has_pending()?);
    let mut payload = [0u8; 14];
    reopened_shard.read_payload(extent, &mut payload)?;
    assert_eq!(&payload, b"winner-payload");
    Ok(())
}

#[test]
fn embedded_pair_and_single_constructors_serialize_both_lanes() -> Result<()> {
    use crate::block_container::RingLane;
    use std::sync::atomic::AtomicUsize;

    // Direction 1: single constructor wins for shard 0 or shard 1 while paired constructor races.
    for single_shard in [0u16, 1u16] {
        let dir = tempfile::tempdir()?;
        let store = create_pool(dir.path());
        let container = Arc::clone(store.block_container());

        let prepare_calls = Arc::new(AtomicUsize::new(0));
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let (contended_tx, contended_rx) = mpsc::channel();
        let release_rx = Arc::new(Mutex::new(release_rx));
        let calls_hook = Arc::clone(&prepare_calls);
        store
            .inner
            .journal
            .set_init_after_prepare(Some(Arc::new(move |_| {
                if calls_hook.fetch_add(1, Ordering::SeqCst) == 0 {
                    entered_tx.send(()).expect("signal single after prepare");
                    release_rx
                        .lock()
                        .expect("lock release receiver")
                        .recv()
                        .expect("wait for release");
                }
            })));
        store
            .inner
            .journal
            .set_init_lock_contended(Some(Arc::new(move |shard| {
                let _ = contended_tx.send(shard);
            })));

        let c_single = Arc::clone(&container);
        let s_single = Arc::clone(&store);
        let rx_single =
            spawn_bounded(move || Shard::create_embedded(&c_single, s_single, single_shard));

        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("single reaches after_prepare");
        let lane0_snapshot = read_lane_log_bytes(&container, RingLane::ApprovalLane0)?;
        let lane1_snapshot = read_lane_log_bytes(&container, RingLane::ApprovalLane1)?;

        let pair_finished = Arc::new(AtomicBool::new(false));
        let pair_finished_flag = Arc::clone(&pair_finished);
        let c_pair = Arc::clone(&container);
        let s_pair = Arc::clone(&store);
        let rx_pair = spawn_bounded(move || {
            let res =
                Shard::create_embedded_pair_with_binding(&c_pair, s_pair, [0, 1], |tx, inst| {
                    tx.put(b"pair-bind", &inst.to_be_bytes())
                });
            pair_finished_flag.store(true, Ordering::Release);
            res
        });

        let contended_shard = contended_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("paired constructor contends on single shard init lock");
        assert_eq!(contended_shard, single_shard);

        assert!(
            !pair_finished.load(Ordering::Acquire),
            "paired constructor must stay serialized while single shard {single_shard} initializes"
        );
        assert_eq!(prepare_calls.load(Ordering::Acquire), 1);
        assert_eq!(
            read_lane_log_bytes(&container, RingLane::ApprovalLane0)?,
            lane0_snapshot
        );
        assert_eq!(
            read_lane_log_bytes(&container, RingLane::ApprovalLane1)?,
            lane1_snapshot
        );

        release_tx.send(()).expect("release single winner");
        let winner = rx_single
            .recv_timeout(Duration::from_secs(10))
            .expect("single winner completes")?;
        let pair_res = rx_pair
            .recv_timeout(Duration::from_secs(10))
            .expect("pair loser completes");
        assert!(matches!(pair_res, Err(Error::Conflict(_))));
        assert_eq!(prepare_calls.load(Ordering::Acquire), 1);
        assert_eq!(
            read_lane_log_bytes(&container, RingLane::ApprovalLane0)?,
            lane0_snapshot
        );
        assert_eq!(
            read_lane_log_bytes(&container, RingLane::ApprovalLane1)?,
            lane1_snapshot
        );
        assert!(store.get(b"pair-bind")?.is_none());
        drop((winner, container, store));

        let reopened = reopen_pool(dir.path());
        let reopened_shard = Shard::open_embedded(
            reopened.block_container(),
            reopened.clone(),
            single_shard,
            true,
        )?;
        assert!(!reopened_shard.has_pending()?);
    }

    // Direction 2: paired constructor wins while single constructor races for shard 0 or shard 1.
    for single_shard in [0u16, 1u16] {
        let dir = tempfile::tempdir()?;
        let store = create_pool(dir.path());
        let container = Arc::clone(store.block_container());

        let prepare_calls = Arc::new(AtomicUsize::new(0));
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let (contended_tx, contended_rx) = mpsc::channel();
        let release_rx = Arc::new(Mutex::new(release_rx));
        let calls_hook = Arc::clone(&prepare_calls);
        store
            .inner
            .journal
            .set_init_after_prepare(Some(Arc::new(move |shard| {
                calls_hook.fetch_add(1, Ordering::SeqCst);
                if shard == single_shard {
                    entered_tx.send(()).expect("signal pair after prepare");
                    release_rx
                        .lock()
                        .expect("lock release receiver")
                        .recv()
                        .expect("wait for release");
                }
            })));
        store
            .inner
            .journal
            .set_init_lock_contended(Some(Arc::new(move |shard| {
                let _ = contended_tx.send(shard);
            })));

        let c_pair = Arc::clone(&container);
        let s_pair = Arc::clone(&store);
        let rx_pair = spawn_bounded(move || {
            Shard::create_embedded_pair_with_binding(&c_pair, s_pair, [0, 1], |tx, inst| {
                tx.put(b"pair-bind", &inst.to_be_bytes())
            })
        });

        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("pair reaches after_prepare for target shard");
        let target_lane = if single_shard == 0 {
            RingLane::ApprovalLane0
        } else {
            RingLane::ApprovalLane1
        };
        let target_lane_snapshot = read_lane_log_bytes(&container, target_lane)?;

        let single_finished = Arc::new(AtomicBool::new(false));
        let single_finished_flag = Arc::clone(&single_finished);
        let c_single = Arc::clone(&container);
        let s_single = Arc::clone(&store);
        let rx_single = spawn_bounded(move || {
            let res = Shard::create_embedded(&c_single, s_single, single_shard);
            single_finished_flag.store(true, Ordering::Release);
            res
        });

        let contended_shard = contended_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("single constructor contends on paired init lock");
        assert_eq!(contended_shard, single_shard);

        assert!(
            !single_finished.load(Ordering::Acquire),
            "single constructor for shard {single_shard} must stay serialized behind paired init"
        );
        assert_eq!(
            read_lane_log_bytes(&container, target_lane)?,
            target_lane_snapshot
        );

        release_tx.send(()).expect("release pair winner");
        let [s0, s1] = rx_pair
            .recv_timeout(Duration::from_secs(10))
            .expect("pair winner completes")?;
        let single_res = rx_single
            .recv_timeout(Duration::from_secs(10))
            .expect("single loser completes");
        assert!(matches!(single_res, Err(Error::Conflict(_))));
        assert_eq!(prepare_calls.load(Ordering::Acquire), 2);
        assert_eq!(
            read_lane_log_bytes(&container, target_lane)?,
            target_lane_snapshot
        );
        assert!(store.get(b"pair-bind")?.is_some());
        drop((s0, s1, container, store));

        let reopened = reopen_pool(dir.path());
        for shard in [0u16, 1u16] {
            let reopened_shard =
                Shard::open_embedded(reopened.block_container(), reopened.clone(), shard, true)?;
            assert!(!reopened_shard.has_pending()?);
        }
    }

    Ok(())
}

#[test]
fn embedded_pair_constructors_in_opposite_orders_are_deadlock_free() -> Result<()> {
    use std::sync::{Barrier, atomic::AtomicUsize};

    for round in 0..6 {
        let dir = tempfile::tempdir()?;
        let store = create_pool(dir.path());
        let container = Arc::clone(store.block_container());
        let prepare_calls = Arc::new(AtomicUsize::new(0));
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let (contended_tx, contended_rx) = mpsc::channel();
        let release_rx = Arc::new(Mutex::new(release_rx));
        let calls_hook = Arc::clone(&prepare_calls);
        store
            .inner
            .journal
            .set_init_after_prepare(Some(Arc::new(move |_| {
                let count = calls_hook.fetch_add(1, Ordering::SeqCst);
                if round == 0 && count == 0 {
                    entered_tx.send(()).expect("signal winner after prepare");
                    release_rx
                        .lock()
                        .expect("lock release receiver")
                        .recv()
                        .expect("wait for release");
                }
            })));
        if round == 0 {
            store
                .inner
                .journal
                .set_init_lock_contended(Some(Arc::new(move |shard| {
                    let _ = contended_tx.send(shard);
                })));
        }

        let barrier = Arc::new(Barrier::new(2));
        let c_a = Arc::clone(&container);
        let s_a = Arc::clone(&store);
        let b_a = Arc::clone(&barrier);
        let rx_a = spawn_bounded(move || {
            b_a.wait();
            Shard::create_embedded_pair_with_binding(&c_a, s_a, [0, 1], |tx, inst| {
                tx.put(b"pair-order", &inst.to_be_bytes())
            })
        });

        let c_b = Arc::clone(&container);
        let s_b = Arc::clone(&store);
        let b_b = Arc::clone(&barrier);
        let rx_b = spawn_bounded(move || {
            b_b.wait();
            Shard::create_embedded_pair_with_binding(&c_b, s_b, [1, 0], |tx, inst| {
                tx.put(b"pair-order", &inst.to_be_bytes())
            })
        });

        if round == 0 {
            entered_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("round 0 winner reaches after_prepare");
            // Both [0, 1] and [1, 0] must acquire shard 0 first, so contention happens on shard 0.
            let contended_shard = contended_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("opposite-order caller contends on canonical shard 0 lock");
            assert_eq!(contended_shard, 0);
            release_tx.send(()).expect("release round 0 winner");
        }

        let res_a = rx_a
            .recv_timeout(Duration::from_secs(10))
            .expect("pair [0, 1] completes within timeout (no deadlock)");
        let res_b = rx_b
            .recv_timeout(Duration::from_secs(10))
            .expect("pair [1, 0] completes within timeout (no deadlock)");

        match (res_a, res_b) {
            (Ok([s0, s1]), Err(Error::Conflict(_))) | (Err(Error::Conflict(_)), Ok([s0, s1])) => {
                drop((s0, s1));
            }
            (a, b) => panic!(
                "expected exactly one winner and one Conflict, got ({:?}, {:?})",
                a.err(),
                b.err()
            ),
        }
        assert_eq!(prepare_calls.load(Ordering::Acquire), 2);
        assert!(store.get(b"pair-order")?.is_some());
        drop((container, store));

        let reopened = reopen_pool(dir.path());
        for shard in [0u16, 1u16] {
            let reopened_shard =
                Shard::open_embedded(reopened.block_container(), reopened.clone(), shard, true)?;
            assert!(!reopened_shard.has_pending()?);
        }
    }

    Ok(())
}

#[test]
fn embedded_pair_binding_callback_reentrant_open_returns_conflict_without_deadlock() -> Result<()> {
    for target_shard in [0u16, 1u16] {
        let dir = tempfile::tempdir()?;
        let store = create_pool(dir.path());
        let container = Arc::clone(store.block_container());

        let c_run = Arc::clone(&container);
        let s_run = Arc::clone(&store);
        let rx = spawn_bounded(move || {
            let c_cb = Arc::clone(&c_run);
            let s_cb = Arc::clone(&s_run);
            Shard::create_embedded_pair_with_binding(&c_run, s_run, [0, 1], move |tx, inst| {
                let reopen_res =
                    Shard::open_embedded(&c_cb, Arc::clone(&s_cb), target_shard, false);
                assert!(
                    matches!(reopen_res, Err(Error::Conflict(_))),
                    "reentrant open_embedded on shard {target_shard} must return Conflict instead of deadlocking"
                );
                let recreate_res = Shard::create_embedded(&c_cb, s_cb, target_shard);
                assert!(
                    matches!(recreate_res, Err(Error::Conflict(_))),
                    "reentrant create_embedded on shard {target_shard} must return Conflict instead of deadlocking"
                );
                tx.put(b"pair-bind", &inst.to_be_bytes())
            })
        });

        let [s0, s1] = rx.recv_timeout(Duration::from_secs(5)).expect(
            "create_embedded_pair_with_binding must not self-deadlock on callback reentry",
        )?;
        assert!(store.get(b"pair-bind")?.is_some());
        drop((s0, s1, container, store));

        let reopened = reopen_pool(dir.path());
        for shard in [0u16, 1u16] {
            let reopened_shard =
                Shard::open_embedded(reopened.block_container(), reopened.clone(), shard, true)?;
            assert!(!reopened_shard.has_pending()?);
        }
    }

    Ok(())
}
