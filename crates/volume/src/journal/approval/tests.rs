use super::*;
use crate::{
    Address, Store,
    device::{FaultAction, FaultInjection},
    journal::{
        SLOTS, Shard,
        tests::{create_pool, reopen_pool},
    },
    test_support::inject_store_fault,
};
use std::{
    sync::{Arc, mpsc},
    thread,
    time::Duration,
};

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
enum Resource {
    Volume(u128),
}

fn span(resource: Resource, start: u64, end: u64) -> Access<Resource> {
    Access {
        resource,
        start,
        end,
        write: true,
    }
}

fn edit(value: u8) -> [u8; Decision::HEADER_BYTES + 1] {
    let mut encoded = [0; Decision::HEADER_BYTES + 1];
    encoded[Decision::HEADER_BYTES] = value;
    encoded
}

fn approve_one(
    journal: &ApprovalJournal,
    epoch: u64,
    encoded: &mut [u8],
    body: &[u8],
    mut project: impl FnMut(Payload<'_>, &crate::journal::Record) -> Result<()>,
) -> Result<(usize, crate::journal::PublishedRecord)> {
    let frames = [body];
    let mut records = [BatchRecord {
        batch_index: 0,
        epoch,
        encoded,
        descriptor: &[],
        frames: &frames,
    }];
    let (lane, mut published) = journal.approve_batch(&mut records, |_, p, r| project(p, r))?;
    Ok((lane, published.pop().unwrap()))
}

fn open_pair(
    store: &Arc<Store>,
    create: bool,
    f: impl FnMut(Payload<'_>, &crate::journal::Record, Decision<'_>) -> Result<()>,
) -> Result<ApprovalJournal> {
    let container = store.block_container();
    let shards = if create {
        [
            Shard::create_embedded(container, store.clone(), 0)?,
            Shard::create_embedded(container, store.clone(), 1)?,
        ]
    } else {
        [
            Shard::open_embedded(container, store.clone(), 0, true)?,
            Shard::open_embedded(container, store.clone(), 1, true)?,
        ]
    };
    ApprovalJournal::recover(shards, f)
}

#[test]
fn approval_journal_recovery_checkpoint_faults_and_lane_availability() -> Result<()> {
    {
        let dir = tempfile::tempdir()?;
        let store = create_pool(dir.path());
        let journal = open_pair(&store, true, |_, _, _| unreachable!())?;
        let checkpoint_writer = store.begin_write()?;
        thread::scope(|scope| -> Result<()> {
            let ((staged, ready), (resume, released)) = (mpsc::channel(), mpsc::channel());
            let jref = &journal;
            let slow = scope.spawn(move || -> Result<()> {
                let (_lane, _) = jref.claim_lane()?;
                let _append = jref.lanes[0].append(b"unpublished")?;
                staged.send(()).unwrap();
                released.recv_timeout(Duration::from_secs(3)).unwrap();
                Err(Error::Conflict("abandon staged append".into()))
            });
            ready.recv_timeout(Duration::from_secs(3)).unwrap();
            let (lane, first) = approve_one(&journal, 7, &mut edit(1), b"first", |_, _| {
                assert!(matches!(
                    approve_one(&journal, 7, &mut edit(0), b"blocked", |_, _| Ok(())),
                    Err(Error::ResourceExhausted(_))
                ));
                Ok(())
            })?;
            resume.send(()).unwrap();
            assert!(
                matches!(slow.join().unwrap(), Err(Error::Conflict(_)))
                    && (lane, Decision::decode(&first)?.order) == (1, 1)
            );
            Ok(())
        })?;
        checkpoint_writer.abort()?;
        drop((journal, store));

        let store = reopen_pool(dir.path());
        let mut first_orders = Vec::new();
        let journal = open_pair(&store, false, |lane, _, d| {
            first_orders.push((lane.lane(), d.order));
            Ok(())
        })?;
        assert_eq!(first_orders, [(1, 1)]);
        assert_eq!(
            journal
                .checkpoint(
                    1,
                    |mut tx, payload, _, _| {
                        tx.put(b"sector", &payload.segment_address(0, 5)?.encode())?;
                        Ok(tx)
                    },
                    |_| Ok(())
                )?
                .count(),
            1
        );
        approve_one(&journal, 8, &mut edit(2), b"second", |_, _| Ok(()))?;
        drop((journal, store));

        let store = reopen_pool(dir.path());
        let mut recovered = Vec::new();
        let journal = open_pair(&store, false, |lane, rec, d| {
            recovered.push((lane.lane(), rec.sequence(), d.order, d.epoch));
            Ok(())
        })?;
        assert_eq!(recovered, [(0, 1, 2, 8)]);
        let mut out = [0; 5];
        store.read_bytes(Address::decode(&store.get(b"sector")?.unwrap())?, &mut out)?;
        assert_eq!(&out, b"first");
        let (_, third) = approve_one(&journal, 8, &mut edit(3), b"third", |_, _| Ok(()))?;
        assert_eq!(Decision::decode(&third)?.order, 3);
    }

    {
        let dir = tempfile::tempdir()?;
        let store = create_pool(dir.path());
        let journal = open_pair(&store, true, |_, _, _| unreachable!())?;
        thread::scope(|scope| -> Result<()> {
            let ((started, projecting), (resume, released)) = (mpsc::channel(), mpsc::channel());
            let jref = &journal;
            let slow = scope.spawn(move || {
                approve_one(jref, 1, &mut edit(b'a'), b"first", |_, _| {
                    started.send(()).unwrap();
                    released.recv_timeout(Duration::from_secs(3)).unwrap();
                    Ok(())
                })
            });
            projecting.recv_timeout(Duration::from_secs(3)).unwrap();
            let result = (|| -> Result<()> {
                let (lane, second) =
                    approve_one(&journal, 1, &mut edit(b'b'), b"second", |_, _| Ok(()))?;
                assert_eq!((lane, Decision::decode(&second)?.order), (1, 2));
                assert!(matches!(
                    journal.checkpoint(
                        1,
                        |mut tx, _, _, d| {
                            tx.put(b"visible-peer", d.mutation)?;
                            Err(Error::Conflict("interrupt".into()))
                        },
                        |_| unreachable!()
                    ),
                    Err(Error::Conflict(_))
                ));
                assert!(store.get(b"visible-peer")?.is_none());
                assert_eq!(
                    journal
                        .checkpoint(
                            1,
                            |mut tx, lane, _, d| {
                                assert_eq!((lane.lane(), d.order), (1, 2));
                                tx.put(b"visible-peer", d.mutation)?;
                                Ok(tx)
                            },
                            |_| Ok(())
                        )?
                        .count(),
                    1
                );
                Ok(())
            })();
            resume.send(()).unwrap();
            slow.join().unwrap()?;
            result
        })?;
        drop((journal, store));

        let store = reopen_pool(dir.path());
        assert_eq!(
            store.get(b"visible-peer")?.as_deref(),
            Some(b"b".as_slice())
        );
        let mut replayed = Vec::new();
        open_pair(&store, false, |lane, _, d| {
            replayed.push((lane.lane(), d.order, d.mutation[0]));
            Ok(())
        })?;
        assert_eq!(replayed, [(0, 1, b'a')]);
    }

    {
        let key = |lane| [b'k', lane as u8];
        let run = |fault: Option<FaultInjection>| -> Result<usize> {
            let dir = tempfile::tempdir()?;
            let store = create_pool(dir.path());
            let journal = open_pair(&store, true, |_, _, _| unreachable!())?;
            approve_one(&journal, 1, &mut edit(1), b"a", |_, _| {
                approve_one(&journal, 1, &mut edit(2), b"b", |_, _| Ok(()))?;
                Ok(())
            })?;
            {
                let mut tx = store.begin_write()?;
                tx.inject_fault(fault)?;
                tx.abort()?;
            }
            let result = journal.checkpoint(
                2,
                |mut tx, lane, _, d| {
                    tx.put(&key(lane.lane()), &d.order.to_be_bytes())?;
                    Ok(tx)
                },
                |_| Ok(()),
            );
            let events = store.inner.group.lock().unwrap().io_events();
            assert_eq!(result.is_err(), fault.is_some());
            drop((journal, store));

            let store = reopen_pool(dir.path());
            let mut replayed = Vec::new();
            open_pair(&store, false, |lane, _, d| {
                replayed.push((lane.lane(), d.order));
                Ok(())
            })?;
            let snap = store.snapshot()?;
            match [snap.get(&key(0))?, snap.get(&key(1))?] {
                [None, None] => assert_eq!(replayed, [(0, 1), (1, 2)]),
                [Some(a), Some(b)] => assert!(
                    (&*a, &*b) == (&1u64.to_be_bytes()[..], &2u64.to_be_bytes()[..])
                        && replayed.is_empty()
                ),
                _ => panic!("checkpoint published only one lane"),
            }
            Ok(events)
        };
        let events = run(None)?;
        run(Some(FaultInjection {
            event: 1,
            action: FaultAction::FailBefore,
        }))?;
        run(Some(FaultInjection {
            event: events,
            action: FaultAction::FailAfter,
        }))?;
    }

    let dir = tempfile::tempdir()?;
    let store = create_pool(dir.path());
    let journal = open_pair(&store, true, |_, _, _| unreachable!())?;
    let mut decision = edit(0);
    for seq in 1..=SLOTS {
        let (lane, rec) = approve_one(&journal, 1, &mut decision, b"a", |_, _| Ok(()))?;
        assert_eq!((lane, rec.sequence()), (0, seq));
    }
    let (lane, rec) = approve_one(&journal, 1, &mut decision, b"b", |_, _| Ok(()))?;
    assert_eq!((lane, rec.sequence()), (1, 1));
    assert_eq!(
        journal
            .checkpoint_prepared(
                1,
                |through| {
                    assert_eq!(through, [SLOTS, 1]);
                    journal.store().begin_write()?.abort()
                },
                |_, tx, _, _, _| Ok((tx, true)),
                |_| {
                    let (lane, rec) =
                        approve_one(&journal, 1, &mut decision, b"peer", |_, _| Ok(()))?;
                    assert_eq!((lane, rec.sequence()), (1, 2));
                    Ok(())
                }
            )?
            .count(),
        1
    );
    let (lane, rec) = approve_one(&journal, 1, &mut decision, b"c", |_, _| Ok(()))?;
    assert_eq!((lane, rec.sequence()), (0, SLOTS + 1));
    Ok(())
}

#[test]
fn replicated_gja2_hook_enforces_quorum_before_visible_and_preserves_origin_operation_id()
-> Result<()> {
    let dir_primary = tempfile::tempdir()?;
    let primary_exec = Executor::<[Access<Resource>; 1], u8, 4>::new(open_pair(
        &create_pool(dir_primary.path()),
        true,
        |_, _, _| unreachable!(),
    )?)?;

    let (mut captured_origin, mut primary_op_id) = (None, 0u128);
    let r1 = primary_exec.register([span(Resource::Volume(1), 0, 1)])?;
    primary_exec.prepared(r1, 1)?;
    primary_exec.dispatch_batch(Duration::from_millis(10), |work| {
        let Work::Mutations(items, publication) = work else {
            panic!()
        };
        let (receipt, _) = items.into_iter().next().unwrap();
        let (mut encoded, frames) = (edit(b'x'), [b"hello-gja2".as_slice()]);
        let mut rec = [BatchRecord {
            batch_index: 0,
            epoch: 7,
            encoded: &mut encoded,
            descriptor: &[],
            frames: &frames,
        }];
        let (hook_ran, projected) = (std::cell::Cell::new(false), std::cell::Cell::new(false));
        let res = publication.commit_batch_replicated(
            3,
            &mut rec,
            |_, published| {
                assert!(!projected.get() && primary_exec.visible_sequences() == [0, 0]);
                // The quorum hook commits through the batch: the log end must already hold it.
                assert_eq!(
                    (primary_exec.last_order(), primary_exec.last_term()),
                    (1, 3)
                );
                assert_eq!(primary_exec.projected_order(), 0);
                let d = Decision::decode(&published[0])?;
                assert_eq!(
                    (d.order, d.epoch, d.term, d.mutation),
                    (1, 7, 3, b"x".as_slice())
                );
                captured_origin = d.origin;
                hook_ran.set(true);
                Ok(())
            },
            |_, _, _| unreachable!("no log tail precedes the batch"),
            |_, payload, record| {
                assert!(hook_ran.get());
                primary_op_id = payload.operation_id_for(&Decision::decode(record)?, 2);
                assert_eq!(primary_op_id, payload.operation_id(2));
                projected.set(true);
                Ok(())
            },
        );
        assert!(res.is_ok() && projected.get());
        BatchOutcomes::single((receipt, Ok(())))
    })?;
    assert_eq!(
        (
            primary_exec.last_order(),
            primary_exec.last_term(),
            primary_exec.visible_sequences()
        ),
        (1, 3, [1, 0])
    );

    let (origin_incarnation, origin_sequence) = captured_origin.expect("GJA2 carries origin");
    let dir_follower = tempfile::tempdir()?;
    let follower_store = create_pool(dir_follower.path());
    let follower_exec = Executor::<[Access<Resource>; 1], u8, 4>::new(open_pair(
        &follower_store,
        true,
        |_, _, _| unreachable!(),
    )?)?;
    let mut follower_op_id = 0u128;
    follower_exec.append_replicated(&[ReplicatedRecord {
        order: 1,
        epoch: 7,
        term: 3,
        origin_incarnation,
        origin_sequence,
        mutation: b"x",
        payload: b"hello-gja2",
    }])?;
    // Appended but uncommitted: durable, invisible, and not projected.
    assert_eq!(
        (
            follower_exec.visible_sequences(),
            follower_exec.projected_order()
        ),
        ([0, 0], 0)
    );
    follower_exec.project_through(1, |payload, _, decision| {
        follower_op_id = payload.operation_id_for(&decision, 2);
        assert_ne!(payload.operation_id(2), primary_op_id);
        Ok(())
    })?;
    assert_eq!(
        (follower_op_id, follower_exec.visible_sequences()),
        (primary_op_id, [1, 0])
    );

    follower_exec.checkpoint(1, |tx, _, _, _| Ok(tx), |_| Ok(()))?;
    drop((follower_exec, follower_store));
    let reopened = open_pair(
        &reopen_pool(dir_follower.path()),
        false,
        |_, _, _| unreachable!(),
    )?;
    assert_eq!((reopened.last_order(), reopened.last_term()), (1, 3));

    let r2 = primary_exec.register([span(Resource::Volume(2), 0, 1)])?;
    primary_exec.prepared(r2, 2)?;
    let (visible_before, mut project_called) = (primary_exec.visible_sequences(), false);
    let outcomes = primary_exec
        .dispatch_batch(Duration::from_millis(10), |work| {
            let Work::Mutations(items, publication) = work else {
                panic!()
            };
            let (receipt, _) = items.into_iter().next().unwrap();
            let (mut encoded, frames) = (edit(b'y'), [b"fail-quorum".as_slice()]);
            let mut rec = [BatchRecord {
                batch_index: 0,
                epoch: 8,
                encoded: &mut encoded,
                descriptor: &[],
                frames: &frames,
            }];
            let res = publication.commit_batch_replicated(
                3,
                &mut rec,
                |_, _| Err(Error::OutcomeUnknown("quorum lost".into())),
                |_, _, _| unreachable!("nothing commits without quorum"),
                |_, _, _| {
                    project_called = true;
                    Ok(())
                },
            );
            BatchOutcomes::single((receipt, res.map(|_| ())))
        })?
        .expect("dispatched batch");
    assert!(
        !project_called
            && matches!(outcomes[0].1, Err(Error::OutcomeUnknown(_)))
            && primary_exec.visible_sequences() == visible_before
            && primary_exec.require_healthy().is_err()
    );
    Ok(())
}

fn replicated(order: u64, term: u64, mutation: &'static [u8]) -> ReplicatedRecord<'static> {
    ReplicatedRecord {
        order,
        epoch: 1,
        term,
        origin_incarnation: [7; 16],
        origin_sequence: order,
        mutation,
        payload: mutation,
    }
}

fn log_terms(journal: &ApprovalJournal) -> Result<Vec<(u64, u64, Vec<u8>)>> {
    Ok(journal
        .read_log(0, None, usize::MAX, usize::MAX, true)?
        .entries
        .into_iter()
        .map(|entry| (entry.order, entry.term, entry.payload.unwrap_or_default()))
        .collect())
}

/// A divergent uncommitted tail is removed (even from the middle of one publication batch) and
/// replaced by the new leader's entries; the committed prefix is immutable and survives a crash.
#[test]
fn replicated_log_divergent_suffix_truncates_mid_batch_and_survives_reopen() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = create_pool(dir.path());
    let journal = open_pair(&store, true, |_, _, _| unreachable!())?;
    // One publication batch holding orders 1..=3, all written in deposed term 1.
    journal.append_replicated(&[
        replicated(1, 1, b"a"),
        replicated(2, 1, b"stale-b"),
        replicated(3, 1, b"stale-c"),
    ])?;
    assert_eq!((journal.last_order(), journal.projected_order()), (3, 0));
    assert_eq!(journal.visible_sequences(), [0, 0]);

    let mut projected = Vec::new();
    journal.project_through(1, |_, _, decision| {
        projected.push(decision.order);
        Ok(())
    })?;
    assert_eq!((projected, journal.projected_order()), (vec![1], 1));
    assert!(matches!(journal.truncate_after(0), Err(Error::Conflict(_))));

    journal.truncate_after(1)?;
    assert_eq!((journal.last_order(), journal.last_term()), (1, 1));
    journal.append_replicated(&[replicated(2, 2, b"b"), replicated(3, 2, b"c")])?;
    let expected = vec![
        (1, 1, b"a".to_vec()),
        (2, 2, b"b".to_vec()),
        (3, 2, b"c".to_vec()),
    ];
    assert_eq!(log_terms(&journal)?, expected);

    // Crash: the trimmed batch head (order 1) must not be discarded as a torn tail.
    drop((journal, store));
    let store = reopen_pool(dir.path());
    let journal = open_pair(&store, false, |_, _, _| unreachable!())?;
    assert_eq!((journal.last_order(), journal.last_term()), (3, 2));
    assert_eq!(log_terms(&journal)?, expected);
    // Recovery projects nothing above the checkpoint: commitment is re-learned from the leader.
    assert_eq!(journal.projected_order(), 0);
    Ok(())
}

type ReplExec = Executor<[Access<Resource>; 1], u8, 4>;

/// Publish one primary write in `term` through the replicated path with quorum hook `hook`,
/// recording the orders handed to the committed-tail and batch projections.
fn approve_replicated(
    exec: &ReplExec,
    resource: u128,
    term: u64,
    hook: impl FnOnce(&ReplExec) -> Result<()>,
    tail: &mut Vec<u64>,
    batch: &mut Vec<u64>,
) -> Result<()> {
    let receipt = exec.register([span(Resource::Volume(resource), 0, 1)])?;
    exec.prepared(receipt, 1)?;
    let batch_started = std::cell::Cell::new(false);
    let outcomes = exec
        .dispatch_batch(Duration::from_millis(10), |work| {
            let Work::Mutations(items, publication) = work else {
                panic!("expected a mutation batch")
            };
            let (receipt, _) = items.into_iter().next().unwrap();
            let (mut encoded, frames) = (edit(b'w'), [b"leader-write".as_slice()]);
            let mut rec = [BatchRecord {
                batch_index: 0,
                epoch: 1,
                encoded: &mut encoded,
                descriptor: &[],
                frames: &frames,
            }];
            let result = publication.commit_batch_replicated(
                term,
                &mut rec,
                |_, _| hook(exec),
                |_, _, decision| {
                    assert!(!decision.is_barrier(), "a barrier is never projected");
                    assert!(!batch_started.get(), "the tail projects before the batch");
                    tail.push(decision.order);
                    Ok(())
                },
                |_, _, record| {
                    batch_started.set(true);
                    batch.push(Decision::decode(record)?.order);
                    Ok(())
                },
            );
            BatchOutcomes::single((receipt, result.map(|_| ())))
        })?
        .expect("dispatched batch");
    outcomes[0].1.as_ref().map(|_| ()).map_err(Error::duplicate)
}

/// A new leader's barrier commits the earlier-term tail only through quorum on an entry of its
/// own term: before the quorum hook returns nothing is visible, afterwards the tail projects in
/// order ahead of the batch, and the barrier itself is never handed to any callback.
#[test]
fn leadership_barrier_commits_earlier_term_tail_only_after_current_term_quorum() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = create_pool(dir.path());
    let exec = ReplExec::new(open_pair(&store, true, |_, _, _| unreachable!())?)?;
    exec.append_replicated(&[replicated(1, 1, b"a"), replicated(2, 1, b"b")])?;
    assert_eq!(exec.append_barrier(2)?, 3);
    assert!(matches!(exec.append_barrier(1), Err(Error::Conflict(_))));
    assert!(matches!(
        exec.append_barrier(0),
        Err(Error::InvalidArgument(_))
    ));
    let barrier = exec.read_log(2, None, 1, usize::MAX, true)?.entries;
    assert_eq!(
        (
            barrier[0].order,
            barrier[0].term,
            barrier[0].mutation.as_slice()
        ),
        (3, 2, b"GJB1".as_slice())
    );
    assert_eq!(
        (exec.last_order(), exec.last_term(), exec.projected_order()),
        (3, 2, 0)
    );

    let (mut tail, mut batch) = (Vec::new(), Vec::new());
    approve_replicated(
        &exec,
        1,
        2,
        |exec| {
            // Durable but not exposed: neither the tail nor the batch is visible before quorum.
            assert_eq!(
                (
                    exec.last_order(),
                    exec.projected_order(),
                    exec.visible_sequences()
                ),
                (4, 0, [0, 0])
            );
            Ok(())
        },
        &mut tail,
        &mut batch,
    )?;
    assert_eq!((tail, batch), (vec![1, 2], vec![4]));
    assert_eq!(exec.projected_order(), 4);

    let mut checkpointed = Vec::new();
    let cut = exec.checkpoint(
        16,
        |tx, _, _, decision| {
            assert!(!decision.is_barrier());
            checkpointed.push(decision.order);
            Ok(tx)
        },
        |_| Ok(()),
    )?;
    assert_eq!((cut.count(), checkpointed), (4, vec![1, 2, 4]));
    drop((exec, store));
    let store = reopen_pool(dir.path());
    let journal = open_pair(&store, false, |_, _, _| unreachable!())?;
    assert_eq!(
        (
            journal.last_order(),
            journal.last_term(),
            journal.projected_order()
        ),
        (4, 2, 4)
    );
    Ok(())
}

/// Without quorum on the leader's batch the earlier-term tail stays uncommitted: invisible,
/// unprojected, and removable by a later leader.
#[test]
fn leadership_barrier_tail_stays_uncommitted_when_quorum_fails() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = create_pool(dir.path());
    let exec = ReplExec::new(open_pair(&store, true, |_, _, _| unreachable!())?)?;
    exec.append_replicated(&[replicated(1, 1, b"a")])?;
    exec.append_barrier(2)?;
    let (mut tail, mut batch) = (Vec::new(), Vec::new());
    let result = approve_replicated(
        &exec,
        1,
        2,
        |_| Err(Error::OutcomeUnknown("quorum lost".into())),
        &mut tail,
        &mut batch,
    );
    assert!(matches!(result, Err(Error::OutcomeUnknown(_))));
    assert!(tail.is_empty() && batch.is_empty());
    assert_eq!(
        (exec.projected_order(), exec.visible_sequences()),
        (0, [0, 0])
    );
    drop((exec, store));
    let store = reopen_pool(dir.path());
    let journal = open_pair(&store, false, |_, _, _| unreachable!())?;
    assert_eq!((journal.last_order(), journal.projected_order()), (3, 0));
    journal.truncate_after(1)?;
    assert_eq!((journal.last_order(), journal.last_term()), (1, 1));
    Ok(())
}

/// A cursor issued by an earlier journal instance must be rejected after truncation, replacement
/// with different payload lengths, and reopen (even though generation resets to zero, lane
/// incarnations match on disk, and the cursor's order matches `after_order`).
#[test]
fn cursor_from_previous_journal_instance_is_rejected_after_truncate_and_reopen() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let stale_cursor = {
        let store = create_pool(dir.path());
        let journal = open_pair(&store, true, |_, _, _| unreachable!())?;
        let initial: Vec<Vec<u8>> = (1..=8u64)
            .map(|order| format!("short-{order:02}").into_bytes())
            .collect();
        let batch: Vec<ReplicatedRecord<'_>> = initial
            .iter()
            .enumerate()
            .map(|(idx, payload)| ReplicatedRecord {
                order: (idx + 1) as u64,
                epoch: 1,
                term: 1,
                origin_incarnation: [0x11; 16],
                origin_sequence: (idx + 1) as u64,
                mutation: payload,
                payload,
            })
            .collect();
        journal.append_replicated(&batch)?;

        let page = journal.read_log(0, None, 4, usize::MAX, true)?;
        let cursor = page.cursor.expect("non-empty page must yield cursor");
        assert_eq!(cursor.order(), 4);

        // Truncate below the cursor's lane sequence and replace with differently-sized payloads so
        // the old segment tail is invalid for the new sequence offsets.
        journal.truncate_after(2)?;
        let replacement: Vec<Vec<u8>> = (3..=8u64)
            .map(|order| vec![(order as u8) + 0x40; 64])
            .collect();
        let new_batch: Vec<ReplicatedRecord<'_>> = replacement
            .iter()
            .enumerate()
            .map(|(idx, payload)| ReplicatedRecord {
                order: (idx + 3) as u64,
                epoch: 1,
                term: 2,
                origin_incarnation: [0x22; 16],
                origin_sequence: (idx + 3) as u64,
                mutation: payload,
                payload,
            })
            .collect();
        journal.append_replicated(&new_batch)?;
        cursor
    };

    // Reopen reloads the same on-disk lane incarnations and resets truncation_generation to 0.
    let store = reopen_pool(dir.path());
    let reopened = open_pair(&store, false, |_, _, _| Ok(()))?;
    let page = reopened.read_log(4, Some(stale_cursor), 4, usize::MAX, true)?;
    let observed: Vec<(u64, u64, usize)> = page
        .entries
        .iter()
        .map(|entry| {
            (
                entry.order,
                entry.term,
                entry.payload.as_ref().map_or(0, Vec::len),
            )
        })
        .collect();
    assert_eq!(
        observed,
        vec![(5, 2, 64), (6, 2, 64), (7, 2, 64), (8, 2, 64)]
    );
    Ok(())
}

/// Durable batch-head overrides currently stored across every lane of `store`.
fn batch_head_keys(store: &Store) -> Result<usize> {
    Ok(store
        .scan_prefix(b"\x80volume/shard-hd/", None, 2 * SLOTS as usize)?
        .entries
        .len())
}

fn checkpoint_committed(journal: &ApprovalJournal) -> Result<usize> {
    Ok(journal
        .checkpoint(16, |tx, _, _, _| Ok(tx), |_| Ok(()))?
        .count())
}

mod partial_checkpoint {
    use super::*;
    use crate::journal::{offsets, proof};

    type Log = Vec<(u64, u64, Vec<u8>)>;
    type Image = (u64, u64, Log, usize);
    const PAYLOADS: [&[u8]; 4] = [b"a", b"b", b"c", b"d"];

    fn reopen(dir: &std::path::Path) -> Result<(Arc<Store>, ApprovalJournal)> {
        let store = reopen_pool(dir);
        let journal = open_pair(&store, false, |_, _, _| unreachable!())?;
        Ok((store, journal))
    }

    fn image(store: &Store, journal: &ApprovalJournal) -> Result<Image> {
        Ok((
            journal.last_order(),
            journal.projected_order(),
            log_terms(journal)?,
            batch_head_keys(store)?,
        ))
    }

    fn entries(orders: std::ops::RangeInclusive<u64>) -> Log {
        orders
            .map(|order| (order, 1, PAYLOADS[order as usize - 1].to_vec()))
            .collect()
    }

    fn seed(dir: &std::path::Path, len: u64, kept: u64, bound: usize) -> Result<usize> {
        let store = create_pool(dir);
        let journal = open_pair(&store, true, |_, _, _| unreachable!())?;
        let batch: Vec<_> = (1..=len)
            .map(|order| replicated(order, 1, PAYLOADS[order as usize - 1]))
            .collect();
        journal.append_replicated(&batch)?;
        if kept < len {
            journal.truncate_after(kept)?;
        }
        journal.project_through(kept, |_, _, _| Ok(()))?;
        Ok(journal
            .checkpoint(bound, |tx, _, _, _| Ok(tx), |_| Ok(()))?
            .count())
    }

    fn assert_recovers(
        dir: &std::path::Path,
        trimmed: bool,
        kept: u64,
        covered: u64,
    ) -> Result<()> {
        let (store, journal) = reopen(dir)?;
        let first = image(&store, &journal)?;
        let overrides = usize::from(trimmed && covered < kept);
        assert_eq!(
            first,
            (kept, covered, entries(covered + 1..=kept), overrides)
        );
        drop((journal, store));
        let (store, journal) = reopen(dir)?;
        assert_eq!(image(&store, &journal)?, first, "replay is not idempotent");
        journal.project_through(kept, |_, _, _| Ok(()))?;
        let rest = (kept - covered) as usize;
        if rest > 0 {
            assert_eq!(checkpoint_committed(&journal)?, rest);
        }
        assert_eq!(batch_head_keys(&store)?, 0);
        journal.append_replicated(&[replicated(kept + 1, 2, b"next")])?;
        drop((journal, store));
        let (store, journal) = reopen(dir)?;
        assert_eq!(
            image(&store, &journal)?,
            (kept + 1, kept, vec![(kept + 1, 2, b"next".to_vec())], 0)
        );
        Ok(())
    }

    #[test]
    fn crash_at_each_bounded_checkpoint_step_recovers_remainder() -> Result<()> {
        let checkpoint = |dir: &std::path::Path, fault: Option<FaultInjection>| -> Result<usize> {
            let store = create_pool(dir);
            let journal = open_pair(&store, true, |_, _, _| unreachable!())?;
            journal.append_replicated(&[
                replicated(1, 1, b"a"),
                replicated(2, 1, b"b"),
                replicated(3, 1, b"c"),
                replicated(4, 1, b"stale-d"),
            ])?;
            journal.truncate_after(3)?;
            journal.project_through(3, |_, _, _| Ok(()))?;
            inject_store_fault(&store, fault)?;
            let result = journal.checkpoint(1, |tx, _, _, _| Ok(tx), |_| Ok(()));
            let events = store.inner.group.lock().unwrap().io_events();
            assert_eq!(result.is_err(), fault.is_some());
            Ok(events)
        };
        let dir = tempfile::tempdir()?;
        let events = checkpoint(dir.path(), None)?;
        assert_recovers(dir.path(), true, 3, 1)?;
        for event in 1..=events {
            for action in [FaultAction::FailBefore, FaultAction::FailAfter] {
                let dir = tempfile::tempdir()?;
                checkpoint(dir.path(), Some(FaultInjection { event, action }))?;
                let (store, journal) = reopen(dir.path())?;
                let covered = journal.projected_order();
                assert!(covered <= 1, "event {event}");
                drop((journal, store));
                assert_recovers(dir.path(), true, 3, covered)?;
            }
        }
        Ok(())
    }

    #[test]
    fn missing_member_after_partial_checkpoint_fails_closed() -> Result<()> {
        for missing in [2u64, 3] {
            let dir = tempfile::tempdir()?;
            assert_eq!(seed(dir.path(), 3, 3, 1)?, 1);
            {
                let store = reopen_pool(dir.path());
                let journal = open_pair(&store, false, |_, _, _| unreachable!())?;
                proof::clear_slot(&journal.lanes[0].io.log, offsets(missing)[0])?;
                journal.lanes[0].io.log.sync_data()?;
            }
            let store = reopen_pool(dir.path());
            assert!(matches!(
                open_pair(&store, false, |_, _, _| unreachable!()),
                Err(Error::Corruption(m)) if m == "shard publication has a gap"
            ));
        }
        Ok(())
    }
}
