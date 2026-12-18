#![allow(clippy::disallowed_types, clippy::disallowed_methods)]
use super::*;
use crate::{
    Limits,
    test_support::{
        approve_store, create_approved_store, create_store, open_approved_store, open_store,
    },
};
use std::{fs, path::Path, thread};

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
