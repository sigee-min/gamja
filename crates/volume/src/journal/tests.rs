#![allow(clippy::disallowed_types, clippy::disallowed_methods)]
use super::*;
use crate::{
    Limits,
    device::{FaultAction, FaultInjection},
    test_support::{
        approve_store, create_approved_store, create_store, inject_store_fault,
        open_approved_store, open_store,
    },
};
use std::{
    borrow::Cow,
    fs,
    path::Path,
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

pub(super) fn create_pool(root: &Path) -> Arc<Store> {
    create_approved_store(root, "pool", 64 << 20, Limits::default())
}

pub(super) fn reopen_pool(root: &Path) -> Arc<Store> {
    open_approved_store(root, "pool", Limits::default())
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
    inject_store_fault(&store, None)?;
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
        inject_store_fault(&store, Some(FaultInjection { event, action }))?;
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
fn fused_publish_bypasses_ring_cancellation_and_fences_failed_payload_syscall() -> Result<()> {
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
    use crate::device::direct_io::{BatchFailure, CANCEL_LINKED_SQES, FAIL_AT};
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

    // A failed ring wait would cancel even SQE 0 in the former linked
    // chain. The durable path must publish without ever entering that ring.
    CANCEL_LINKED_SQES.set(true);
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
    CANCEL_LINKED_SQES.set(false);
    // An actual failed durable syscall still fences, including ECANCELED.
    FAIL_AT.set(Some(BatchFailure {
        index,
        completion,
        wait_error,
    }));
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
        assert!(
            message.contains(&format!("reaped_mask_before_cancel={index},")),
            "{message}"
        );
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
fn embedded_journal_rejects_unapproved_or_mismatched_container_without_mutation() -> Result<()> {
    use crate::block_container::RingLane;

    for mismatched in [false, true] {
        let dir = tempfile::tempdir()?;
        let store = create_store(dir.path(), "pool-a", 64 << 20, Limits::default());
        if mismatched {
            approve_store(&store);
        }
        let other =
            mismatched.then(|| create_store(dir.path(), "pool-b", 64 << 20, Limits::default()));
        let bad_container = Arc::clone(other.as_ref().unwrap_or(&store).block_container());

        let before_gen = store.generation()?;
        let lane0_before = read_lane_log_bytes(&bad_container, RingLane::ApprovalLane0)?;
        let lane1_before = read_lane_log_bytes(&bad_container, RingLane::ApprovalLane1)?;

        assert!(matches!(
            Shard::create_embedded(&bad_container, store.clone(), 0),
            Err(Error::Conflict(_))
        ));
        assert!(matches!(
            Shard::create_embedded_pair_with_binding(
                &bad_container,
                store.clone(),
                [0, 1],
                |tx, inst| tx.put(b"should-not-commit", &inst.to_be_bytes()),
            ),
            Err(Error::Conflict(_))
        ));
        assert_eq!(
            (
                read_lane_log_bytes(&bad_container, RingLane::ApprovalLane0)?,
                read_lane_log_bytes(&bad_container, RingLane::ApprovalLane1)?,
                store.generation()?,
                Shard::has_binding(&store, 0)?,
                Shard::has_binding(&store, 1)?,
                store.get(b"should-not-commit")?.is_none(),
                store.inner.journal.segments[0].get().is_none(),
                store.inner.journal.segments[1].get().is_none(),
            ),
            (
                lane0_before,
                lane1_before,
                before_gen,
                false,
                false,
                true,
                true,
                true
            )
        );

        // Approve (if needed) and create on the store's own container, then verify reopen rejects bad container/unapproved.
        if !mismatched {
            approve_store(&store);
        }
        let shard = Shard::create_embedded(store.block_container(), store.clone(), 0)?;
        let extent = shard
            .append(b"approved-payload")?
            .publish(b"approved-mut")?
            .extent();
        drop((bad_container, shard, store));

        let reopened = open_store(dir.path(), "pool-a", Limits::default());
        if mismatched {
            approve_store(&reopened);
        }
        let bad_reopen = Arc::clone(other.as_ref().unwrap_or(&reopened).block_container());
        let lane0_reopen_before = read_lane_log_bytes(&bad_reopen, RingLane::ApprovalLane0)?;
        let reopened_gen = reopened.generation()?;
        for repair in [false, true] {
            assert!(matches!(
                Shard::open_embedded(&bad_reopen, reopened.clone(), 0, repair),
                Err(Error::Conflict(_))
            ));
        }
        assert_eq!(
            read_lane_log_bytes(&bad_reopen, RingLane::ApprovalLane0)?,
            lane0_reopen_before
        );
        assert_eq!(reopened.generation()?, reopened_gen);
        assert!(reopened.inner.journal.segments[0].get().is_none());

        if !mismatched {
            approve_store(&reopened);
        }
        let opened = Shard::open_embedded(reopened.block_container(), reopened.clone(), 0, true)?;
        assert!(opened.has_pending()?);
        let mut payload = [0u8; 16];
        opened.read_payload(extent, &mut payload)?;
        assert_eq!(&payload, b"approved-payload");
    }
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
    let chunks_per_lap = shard.io.segments.capacity() / chunk.len() as u64;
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
fn reclaim_frees_unreferenced_laps_and_stops_at_kept_boundary() -> Result<()> {
    let chunk = vec![0x5a; 512 * 1024];
    for (keep_seg, expected_seen, expected_reclaimed, refill_chunks) in [
        (None, vec![0u64, 1, 2], 3u64, Some(0u64)),
        (Some(2), vec![0, 1, 2], 2, Some(1)),
        (Some(1), vec![0, 1], 1, None),
    ] {
        let dir = tempfile::tempdir()?;
        let (chunks_per_lap, trailing_addr) =
            seed_complete_laps_and_trailing_partial_lap(dir.path(), 2, &chunk)?;
        let store = reopen_pool(dir.path());
        let shard = Shard::open_embedded(store.block_container(), store.clone(), 1, true)?;
        let mut seen = Vec::new();
        let reclaimed = shard.io.segments.reclaim(&mut |addr| {
            seen.push(addr.segment);
            Ok(keep_seg == Some(addr.segment))
        })?;
        assert_eq!((seen, reclaimed), (expected_seen, expected_reclaimed));
        if let Some(sub) = refill_chunks {
            for _ in 0..(chunks_per_lap - sub) {
                shard.append(&chunk)?.publish(b"post-reclaim")?;
            }
            assert!(matches!(
                shard.append(&chunk),
                Err(Error::ResourceExhausted(msg)) if msg == Shard::NEEDS_CHECKPOINT
            ));
            if keep_seg == Some(2) {
                let mut out = vec![0u8; chunk.len()];
                store.snapshot()?.read_bytes(trailing_addr, &mut out)?;
                assert_eq!(out, chunk);
            }
        }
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

struct InitGate {
    prepare_calls: Arc<std::sync::atomic::AtomicUsize>,
    entered_rx: mpsc::Receiver<()>,
    release_tx: mpsc::Sender<()>,
    contended_rx: mpsc::Receiver<u16>,
}

impl InitGate {
    fn install(
        store: &Store,
        pause_on: impl Fn(u16, usize) -> bool + Send + Sync + 'static,
    ) -> Self {
        let prepare_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let (contended_tx, contended_rx) = mpsc::channel();
        let release_rx = Arc::new(Mutex::new(release_rx));
        let calls = Arc::clone(&prepare_calls);
        store
            .inner
            .journal
            .set_init_after_prepare(Some(Arc::new(move |shard| {
                let n = calls.fetch_add(1, Ordering::SeqCst);
                if pause_on(shard, n) {
                    entered_tx.send(()).expect("signal after prepare");
                    release_rx.lock().unwrap().recv().expect("wait release");
                }
            })));
        store
            .inner
            .journal
            .set_init_lock_contended(Some(Arc::new(move |shard| {
                let _ = contended_tx.send(shard);
            })));
        Self {
            prepare_calls,
            entered_rx,
            release_tx,
            contended_rx,
        }
    }
}

#[test]
fn embedded_constructors_serialize_single_and_pair_races_without_deadlock() -> Result<()> {
    use crate::block_container::RingLane;
    use std::sync::Barrier;

    // 1. Single vs single, single vs pair, and pair vs single serialization.
    for (single_wins, target_shard, loser_is_pair) in [
        (true, 0u16, false),
        (true, 0, true),
        (true, 1, true),
        (false, 0, false),
        (false, 1, false),
    ] {
        let dir = tempfile::tempdir()?;
        let store = create_pool(dir.path());
        let container = Arc::clone(store.block_container());
        let gate = InitGate::install(&store, move |shard, n| {
            if single_wins {
                n == 0
            } else {
                shard == target_shard
            }
        });
        let (c1, s1) = (Arc::clone(&container), Arc::clone(&store));
        let rx_win = spawn_bounded(move || {
            if single_wins {
                Shard::create_embedded(&c1, s1, target_shard).map(|s| vec![s])
            } else {
                Shard::create_embedded_pair_with_binding(&c1, s1, [0, 1], |tx, inst| {
                    tx.put(b"pair-bind", &inst.to_be_bytes())
                })
                .map(|[a, b]| vec![a, b])
            }
        });
        gate.entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("winner prepared");
        let lane0_snap = read_lane_log_bytes(&container, RingLane::ApprovalLane0)?;
        let lane1_snap = read_lane_log_bytes(&container, RingLane::ApprovalLane1)?;

        let loser_done = Arc::new(AtomicBool::new(false));
        let (c2, s2, done) = (
            Arc::clone(&container),
            Arc::clone(&store),
            Arc::clone(&loser_done),
        );
        let rx_lose = spawn_bounded(move || {
            let res = if loser_is_pair {
                Shard::create_embedded_pair_with_binding(&c2, s2, [0, 1], |tx, inst| {
                    tx.put(b"pair-bind", &inst.to_be_bytes())
                })
                .map(|_| ())
            } else {
                Shard::create_embedded(&c2, s2, target_shard).map(|_| ())
            };
            done.store(true, Ordering::Release);
            res
        });
        assert_eq!(
            gate.contended_rx
                .recv_timeout(Duration::from_secs(5))
                .unwrap(),
            target_shard
        );
        assert!(!loser_done.load(Ordering::Acquire));
        assert_eq!(
            read_lane_log_bytes(&container, RingLane::ApprovalLane0)?,
            lane0_snap
        );
        assert_eq!(
            read_lane_log_bytes(&container, RingLane::ApprovalLane1)?,
            lane1_snap
        );

        gate.release_tx.send(()).unwrap();
        let winners = rx_win.recv_timeout(Duration::from_secs(10)).unwrap()?;
        assert!(matches!(
            rx_lose.recv_timeout(Duration::from_secs(10)).unwrap(),
            Err(Error::Conflict(_))
        ));
        assert_eq!(
            gate.prepare_calls.load(Ordering::Acquire),
            if single_wins { 1 } else { 2 }
        );
        assert_eq!(store.get(b"pair-bind")?.is_some(), !single_wins);
        let extent = winners[0]
            .append(b"winner-payload")?
            .publish(b"winner-mut")?
            .extent();
        drop((winners, container, store));

        let reopened = reopen_pool(dir.path());
        let first_shard = if single_wins { target_shard } else { 0 };
        let opened = Shard::open_embedded(
            reopened.block_container(),
            reopened.clone(),
            first_shard,
            true,
        )?;
        assert!(opened.has_pending()?);
        let mut payload = [0u8; 14];
        opened.read_payload(extent, &mut payload)?;
        assert_eq!(&payload, b"winner-payload");
    }

    // 2. Opposite-order pair constructors ([0, 1] vs [1, 0]) acquire canonical shard 0 first (deadlock-free).
    for round in 0..4 {
        let dir = tempfile::tempdir()?;
        let store = create_pool(dir.path());
        let container = Arc::clone(store.block_container());
        let gate = InitGate::install(&store, move |_, n| round == 0 && n == 0);
        let barrier = Arc::new(Barrier::new(2));
        let spawn_pair = |order: [u16; 2]| {
            let (c, s, b) = (
                Arc::clone(&container),
                Arc::clone(&store),
                Arc::clone(&barrier),
            );
            spawn_bounded(move || {
                b.wait();
                Shard::create_embedded_pair_with_binding(&c, s, order, |tx, inst| {
                    tx.put(b"pair-order", &inst.to_be_bytes())
                })
            })
        };
        let (rx_a, rx_b) = (spawn_pair([0, 1]), spawn_pair([1, 0]));
        if round == 0 {
            gate.entered_rx
                .recv_timeout(Duration::from_secs(5))
                .unwrap();
            assert_eq!(
                gate.contended_rx
                    .recv_timeout(Duration::from_secs(5))
                    .unwrap(),
                0
            );
            gate.release_tx.send(()).unwrap();
        }
        match (
            rx_a.recv_timeout(Duration::from_secs(10)).unwrap(),
            rx_b.recv_timeout(Duration::from_secs(10)).unwrap(),
        ) {
            (Ok(pair), Err(Error::Conflict(_))) | (Err(Error::Conflict(_)), Ok(pair)) => drop(pair),
            (a, b) => panic!(
                "expected one winner and one Conflict, got ({:?}, {:?})",
                a.err(),
                b.err()
            ),
        }
        assert_eq!(gate.prepare_calls.load(Ordering::Acquire), 2);
        assert!(store.get(b"pair-order")?.is_some());
        drop((container, store));
        let reopened = reopen_pool(dir.path());
        for shard in [0u16, 1] {
            assert!(
                !Shard::open_embedded(reopened.block_container(), reopened.clone(), shard, true)?
                    .has_pending()?
            );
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
        let (c_run, s_run) = (Arc::clone(&container), Arc::clone(&store));
        let rx = spawn_bounded(move || {
            let (c_cb, s_cb) = (Arc::clone(&c_run), Arc::clone(&s_run));
            Shard::create_embedded_pair_with_binding(&c_run, s_run, [0, 1], move |tx, inst| {
                assert!(matches!(
                    Shard::open_embedded(&c_cb, Arc::clone(&s_cb), target_shard, false),
                    Err(Error::Conflict(_))
                ));
                assert!(matches!(
                    Shard::create_embedded(&c_cb, s_cb, target_shard),
                    Err(Error::Conflict(_))
                ));
                tx.put(b"pair-bind", &inst.to_be_bytes())
            })
        });
        let [s0, s1] = rx.recv_timeout(Duration::from_secs(5)).unwrap()?;
        assert!(store.get(b"pair-bind")?.is_some());
        drop((s0, s1, container, store));
        let reopened = reopen_pool(dir.path());
        for shard in [0u16, 1] {
            assert!(
                !Shard::open_embedded(reopened.block_container(), reopened.clone(), shard, true)?
                    .has_pending()?
            );
        }
    }
    Ok(())
}
