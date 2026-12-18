use super::*;
use crate::{
    Address, Store,
    device::{FaultAction, FaultInjection},
    journal::{
        SLOTS, Shard,
        tests::{create_pool, reopen_pool},
    },
    test_support::{create_approved_store, inject_store_fault, open_approved_store},
};
use std::{
    sync::{Arc, mpsc},
    thread,
    time::Duration,
};

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
enum Resource {
    Volume(u128),
    File(u64, u64),
    Object(u64, u64, &'static str),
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
fn schedule_ordering_cancellation_fairness_ownership_and_batch_picking() -> Result<()> {
    {
        let mut s = Schedule::<_, (), 5>::new(0)?;
        let vol = Resource::Volume(17);
        let (earlier, disjoint, flush, later, other) = (
            s.register([span(vol, 0, 8)])?,
            s.register([span(vol, 8, 16)])?,
            s.register([span(vol, 0, u64::MAX)])?,
            s.register([span(vol, 16, 32)])?,
            s.register([span(Resource::Volume(18), 0, 8)])?,
        );
        for r in [disjoint, flush, later, other] {
            s.prepared(r, ())?;
        }
        assert_eq!(
            (s.take_ready(), s.take_ready(), s.take_ready()),
            (Some((disjoint, ())), Some((other, ())), None)
        );
        s.finish(disjoint)?;
        s.prepared(earlier, ())?;
        assert_eq!(s.take_ready(), Some((earlier, ())));
        s.finish(earlier)?;
        assert_eq!(s.take_ready(), Some((flush, ())));
        s.finish(flush)?;
        assert_eq!(s.take_ready(), Some((later, ())));
    }

    {
        let mut s = Schedule::<_, (), 5>::new(20)?;
        let file = Resource::File(1, 9);
        let _pending = s.register([span(file, 0, 8)])?;
        let key = Resource::Object(9, 42, "key");
        let (put, overwrite, colliding, disjoint) = (
            s.register([span(key, 0, 1)])?,
            s.register([span(key, 0, 1)])?,
            s.register([span(Resource::Object(9, 42, "other"), 0, 1)])?,
            s.register([span(file, 8, 16)])?,
        );
        for r in [put, overwrite, colliding, disjoint] {
            s.prepared(r, ())?;
        }
        assert_eq!(
            (s.take_ready(), s.take_ready(), s.take_ready()),
            (Some((put, ())), Some((colliding, ())), Some((disjoint, ())))
        );
        assert!(s.cancel(put).is_err());
        s.finish(put)?;
        assert_eq!(s.take_ready(), Some((overwrite, ())));

        let mut c = Schedule::<_, (), 3>::new(0)?;
        let v = Resource::Volume(1);
        let (first, crosses, last) = (
            c.register([span(v, 0, 8)])?,
            c.register([span(v, 0, 16)])?,
            c.register([span(v, 8, 16)])?,
        );
        c.prepared(first, ())?;
        c.prepared(last, ())?;
        assert_eq!(c.take_ready(), Some((first, ())));
        c.cancel(crosses)?;
        let reused = c.register([span(v, 8, 16)])?;
        assert!(c.prepared(crosses, ()).is_err());
        c.prepared(reused, ())?;
        assert_eq!(c.take_ready(), Some((last, ())));
        c.finish(first)?;
        c.finish(last)?;
        assert_eq!(c.take_ready(), Some((reused, ())));

        let mut fair = Schedule::<_, (), 2>::new(0)?;
        let low = Resource::Volume(1);
        let (s1, s2) = (
            fair.register([span(low, 0, 1)])?,
            fair.register([span(Resource::Volume(2), 0, 1)])?,
        );
        fair.prepared(s1, ())?;
        fair.prepared(s2, ())?;
        assert_eq!(fair.take_ready(), Some((s1, ())));
        fair.finish(s1)?;
        let recycled = fair.register([span(low, 0, 1)])?;
        fair.prepared(recycled, ())?;
        assert_eq!(
            (fair.take_ready(), fair.take_ready()),
            (Some((s2, ())), Some((recycled, ())))
        );

        let (mut a, mut b) = (
            Schedule::<_, &str, 1>::new(0)?,
            Schedule::<_, _, 1>::new(0)?,
        );
        let (ra, rb) = (
            a.register([span(Resource::Volume(1), 0, 1)])?,
            b.register([span(Resource::Volume(2), 0, 1)])?,
        );
        assert!(b.prepared(ra, "wrong").is_err());
        b.prepared(rb, "ok")?;
        assert_eq!(b.take_ready(), Some((rb, "ok")));
        assert!(b.finish(ra).is_err());
        b.finish(rb)?;
    }

    let mut sched = Schedule::<_, u8, 12>::new(0)?;
    let v1 = Resource::Volume(1);
    let (r0, r1, r2, r3, barrier) = (
        sched.register([span(v1, 0, 4)])?,
        sched.register([span(v1, 2, 6)])?,
        sched.register([span(v1, 8, 12)])?,
        sched.register([span(Resource::Volume(2), 0, 4)])?,
        sched.register([span(Resource::Volume(3), 0, u64::MAX)])?,
    );
    for (r, d) in [(r0, 0), (r1, 1), (r2, 2), (r3, 3)] {
        sched.prepared(r, d)?;
    }
    sched.prepare(barrier, 99, true)?;
    let picked: Vec<_> = sched.take_mutation_batch(MAX_BATCH).into_iter().collect();
    assert_eq!(
        (picked, sched.next_is_barrier(), sched.take_barrier()),
        (
            vec![(r0, 0), (r2, 2), (r3, 3)],
            Some(true),
            Some((barrier, 99))
        )
    );
    sched.finish(r0)?;
    assert_eq!(sched.take_ready(), Some((r1, 1)));
    Ok(())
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

/// The checkpoint cut never passes the projected (committed) order, so uncommitted entries stay
/// removable and a later leader can still replace them.
#[test]
fn replicated_log_checkpoint_never_crosses_committed_order() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = create_pool(dir.path());
    let journal = open_pair(&store, true, |_, _, _| unreachable!())?;
    journal.append_replicated(&[replicated(1, 1, b"a"), replicated(2, 1, b"b")])?;
    let mut checkpointed = Vec::new();
    // Nothing committed: checkpoint has nothing to cut.
    assert_eq!(
        journal
            .checkpoint(16, |tx, _, _, _| Ok(tx), |_| Ok(()))?
            .count(),
        0
    );
    journal.project_through(1, |_, _, _| Ok(()))?;
    let cut = journal.checkpoint(
        16,
        |tx, _, _, decision| {
            checkpointed.push(decision.order);
            Ok(tx)
        },
        |_| Ok(()),
    )?;
    assert_eq!((cut.count(), checkpointed), (1, vec![1]));
    // Order 2 is durable but uncommitted: it is not checkpointable work.
    assert!(journal.pending_status()?.is_empty());
    // Order 2 is above the checkpoint and still removable.
    journal.truncate_after(1)?;
    assert_eq!(journal.last_order(), 1);
    drop((journal, store));
    let store = reopen_pool(dir.path());
    let journal = open_pair(&store, false, |_, _, _| unreachable!())?;
    assert_eq!((journal.last_order(), journal.projected_order()), (1, 1));
    assert!(log_terms(&journal)?.is_empty());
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

/// Restart recovery around the barrier: a crash after its append but before quorum leaves it
/// durable and uncommitted; once committed and checkpointed it survives as the committed floor.
#[test]
fn leadership_barrier_restart_recovers_the_committed_floor() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = create_pool(dir.path());
    let journal = open_pair(&store, true, |_, _, _| unreachable!())?;
    journal.append_replicated(&[replicated(1, 1, b"a")])?;
    assert_eq!(journal.append_barrier(2)?, 2);
    // Crash before quorum on the barrier.
    drop((journal, store));
    let store = reopen_pool(dir.path());
    let journal = open_pair(&store, false, |_, _, _| unreachable!())?;
    assert_eq!(
        (
            journal.last_order(),
            journal.last_term(),
            journal.projected_order()
        ),
        (2, 2, 0)
    );
    // Quorum learned: committing through the barrier projects only the real entry.
    let mut projected = Vec::new();
    journal.project_through(2, |_, _, decision| {
        projected.push(decision.order);
        Ok(())
    })?;
    assert_eq!((projected, journal.projected_order()), (vec![1], 2));
    assert!(matches!(journal.truncate_after(1), Err(Error::Conflict(_))));
    // Crash after quorum but before any checkpoint: commitment is re-learned, nothing is lost.
    drop((journal, store));
    let store = reopen_pool(dir.path());
    let journal = open_pair(&store, false, |_, _, _| unreachable!())?;
    assert_eq!((journal.last_order(), journal.projected_order()), (2, 0));
    journal.project_through(2, |_, _, _| Ok(()))?;
    let cut = journal.checkpoint(16, |tx, _, _, _| Ok(tx), |_| Ok(()))?;
    assert_eq!(cut.count(), 2);
    drop((journal, store));
    let store = reopen_pool(dir.path());
    let journal = open_pair(&store, false, |_, _, _| unreachable!())?;
    assert_eq!(
        (
            journal.last_order(),
            journal.last_term(),
            journal.projected_order()
        ),
        (2, 2, 2)
    );
    assert_eq!(journal.term_at(2)?, Some(2));
    Ok(())
}

/// Cursor-aware sequential reads visit each held proof only a bounded number of times, and
/// transparently re-anchor if a checkpoint or truncation invalidates a previously saved cursor.
#[test]
fn cursor_read_log_visits_bounded_proofs_and_reanchors_after_checkpoint_and_truncation()
-> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = create_pool(dir.path());
    let journal = open_pair(&store, true, |_, _, _| unreachable!())?;
    let total = 48u64;
    let page_size = 4usize;
    let payloads: Vec<Vec<u8>> = (1..=total)
        .map(|order| format!("entry-{order:03}").into_bytes())
        .collect();
    for chunk_start in (0..payloads.len()).step_by(8) {
        let chunk_end = (chunk_start + 8).min(payloads.len());
        let batch: Vec<ReplicatedRecord<'_>> = (chunk_start..chunk_end)
            .map(|idx| ReplicatedRecord {
                order: (idx + 1) as u64,
                epoch: 1,
                term: 1,
                origin_incarnation: [0x11; 16],
                origin_sequence: (idx + 1) as u64,
                mutation: &payloads[idx],
                payload: &payloads[idx],
            })
            .collect();
        journal.append_replicated(&batch)?;
    }

    let reads_before = journal.proof_read_count();
    let mut after = 0u64;
    let mut cursor = None;
    let mut collected = Vec::new();
    let mut cursor_at_8 = None;
    let mut cursor_at_40 = None;
    while after < total {
        let page = journal.read_log(after, cursor, page_size, usize::MAX, true)?;
        assert_eq!(page.entries.len(), page_size);
        let next = page.cursor.expect("non-empty page must yield cursor");
        after = next.order();
        assert_eq!(next.term(), 1);
        if after == 8 {
            cursor_at_8 = Some(next);
        }
        if after == 40 {
            cursor_at_40 = Some(next);
        }
        cursor = Some(next);
        collected.extend(
            page.entries
                .into_iter()
                .map(|entry| (entry.order, entry.term)),
        );
    }
    let reads_after = journal.proof_read_count() - reads_before;
    let expected: Vec<(u64, u64)> = (1..=total).map(|order| (order, 1)).collect();
    assert_eq!(collected, expected);
    // 12 frames of 4 entries over a 48-entry held tail: quadratic rescanning would visit ~312+
    // proofs; cursor resumption visits each proof at most twice.
    assert!(
        reads_after <= total * 2,
        "expected bounded proof reads (<= {}), got {reads_after}",
        total * 2
    );

    // Advance checkpoint past cursor_at_8 and verify stale cursor re-anchors from the new checkpoint.
    journal.project_through(16, |_, _, _| Ok(()))?;
    let cut = journal.checkpoint(16, |tx, _, _, _| Ok(tx), |_| Ok(()))?;
    assert_eq!(cut.count(), 16);
    let reanchored = journal.read_log(8, cursor_at_8, 4, usize::MAX, true)?;
    let orders: Vec<u64> = reanchored.entries.iter().map(|entry| entry.order).collect();
    assert_eq!(orders, vec![17, 18, 19, 20]);

    // Truncate uncommitted suffix after 32 and append new term 2 entries; pre-truncation cursor
    // must be ignored via truncation_generation and re-anchored cleanly.
    journal.truncate_after(32)?;
    journal.append_replicated(&[replicated(33, 2, b"new-33"), replicated(34, 2, b"new-34")])?;
    let after_trunc = journal.read_log(32, cursor_at_40, 4, usize::MAX, true)?;
    let terms: Vec<(u64, u64)> = after_trunc
        .entries
        .iter()
        .map(|entry| (entry.order, entry.term))
        .collect();
    assert_eq!(terms, vec![(33, 2), (34, 2)]);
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

/// Trimming exactly at the checkpoint leaves no override: every survivor is already covered.
#[test]
fn trim_at_checkpoint_writes_no_batch_head() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = create_pool(dir.path());
    let journal = open_pair(&store, true, |_, _, _| unreachable!())?;
    journal.append_replicated(&[replicated(1, 1, b"a"), replicated(2, 1, b"stale-b")])?;
    journal.project_through(1, |_, _, _| Ok(()))?;
    assert_eq!(checkpoint_committed(&journal)?, 1);
    journal.truncate_after(1)?;
    assert_eq!(batch_head_keys(&store)?, 0);
    drop((journal, store));
    let store = reopen_pool(dir.path());
    let journal = open_pair(&store, false, |_, _, _| unreachable!())?;
    assert_eq!((journal.last_order(), batch_head_keys(&store)?), (1, 0));
    Ok(())
}

/// Repeated divergent-suffix replacement, checkpointing and restart never accumulates overrides,
/// including across a crash between the removal marker and the proof clear.
#[test]
fn repeated_truncate_replace_checkpoint_restart_cycles_leave_zero_batch_heads() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut store = create_pool(dir.path());
    let mut journal = open_pair(&store, true, |_, _, _| unreachable!())?;
    for round in 0..6u64 {
        let order = journal.last_order() + 1;
        journal.append_replicated(&[
            replicated(order, round + 1, b"keep"),
            replicated(order + 1, round + 1, b"stale"),
            replicated(order + 2, round + 1, b"stale"),
        ])?;
        if round % 2 == 0 {
            journal.truncate_after(order)?;
        } else {
            // Replicated orders publish on lane zero, so lane sequences equal orders here.
            journal.lanes[0].trim_after_crash_before_clear(order)?;
            drop((journal, store));
            store = reopen_pool(dir.path());
            journal = open_pair(&store, false, |_, _, _| unreachable!())?;
        }
        assert_eq!(batch_head_keys(&store)?, 1, "round {round}");
        journal.append_replicated(&[replicated(order + 1, round + 2, b"new")])?;
        journal.project_through(order + 1, |_, _, _| Ok(()))?;
        assert_eq!(checkpoint_committed(&journal)?, 2);
        assert_eq!(batch_head_keys(&store)?, 0, "round {round}");
        drop((journal, store));
        store = reopen_pool(dir.path());
        journal = open_pair(&store, false, |_, _, _| unreachable!())?;
        assert_eq!(batch_head_keys(&store)?, 0, "round {round}");
        assert_eq!(journal.projected_order(), order + 1);
    }
    Ok(())
}

/// Checkpointing with zero overrides never charges unbudgeted scan or guard-read ops, so
/// callers packing up to the documented 3 ops / 256 B tail headroom never stall.
#[test]
fn checkpoint_packs_to_documented_tail_headroom_without_overrides() -> Result<()> {
    use crate::{Limits, PAGE_BYTES, budget::WriteCost};

    let dir = tempfile::tempdir()?;
    let limits = Limits {
        max_write_operations: 6,
        max_write_bytes: 6 * PAGE_BYTES,
        ..Limits::default()
    };
    let store = create_approved_store(dir.path(), "pool", 64 << 20, limits.clone());
    let journal = open_pair(&store, true, |_, _, _| unreachable!())?;
    journal.append_replicated(&[
        replicated(1, 1, b"a"),
        replicated(2, 1, b"b"),
        replicated(3, 1, b"c"),
    ])?;
    journal.project_through(3, |_, _, _| Ok(()))?;

    let mut total = 0usize;
    let mut splits = 0usize;
    while total < 3 {
        let cut = journal.checkpoint_prepared(
            3,
            |_| Ok(()),
            |_, mut tx, _, record, _| {
                // Pack right to 3 ops / 256 B tail headroom: 3 puts of (8 B key + 8098 B val)
                // = 24318 B, leaving 3 ops and 258 B for the tail (overwriting one key keeps
                // CoW page appends within 6 * PAGE_BYTES).
                let cost = WriteCost {
                    operations: 3 + 3,
                    bytes: 3 * (8 + 8098) + 256,
                };
                if !(tx.write_cost() + cost).fits(tx.limits().write_limit()) {
                    return Ok((tx, false));
                }
                for slot in 0..3u8 {
                    let byte = (record.sequence() as u8).wrapping_add(slot);
                    tx.put(b"same-key", &[byte; 8098])?;
                }
                Ok((tx, true))
            },
            |_| Ok(()),
        )?;
        assert_eq!(cut.count(), 1);
        total += cut.count();
        splits += 1;
    }
    assert_eq!((total, splits, batch_head_keys(&store)?), (3, 3, 0));
    drop((journal, store));
    let store = open_approved_store(dir.path(), "pool", limits);
    let journal = open_pair(&store, false, |_, _, _| unreachable!())?;
    assert_eq!((journal.last_order(), journal.projected_order()), (3, 3));
    Ok(())
}

/// Pending batch-head override deletions are accounted for in `checkpoint_prepared` write-budget
/// splitting (both op-limited and byte-limited) and remain replay-safe across partial splits.
#[test]
fn checkpoint_budgets_pending_batch_head_deletions_across_tight_splits() -> Result<()> {
    use crate::{Limits, PAGE_BYTES, budget::WriteCost};

    // 1. Operation-tight split with 6 pending overrides and 3-op / 256-B caller tail headroom.
    {
        let dir = tempfile::tempdir()?;
        let limits = Limits {
            max_write_operations: 9,
            max_write_bytes: 4 * PAGE_BYTES,
            ..Limits::default()
        };
        let store = create_approved_store(dir.path(), "pool", 64 << 20, limits.clone());
        let journal = open_pair(&store, true, |_, _, _| unreachable!())?;
        for order in 1..=6u64 {
            journal.append_replicated(&[
                replicated(order, order, b"keep"),
                replicated(order + 1, order, b"stale"),
            ])?;
            journal.truncate_after(order)?;
        }
        assert_eq!(batch_head_keys(&store)?, 6);
        journal.project_through(6, |_, _, _| Ok(()))?;

        fn apply_op_tight<'store>(
            _: &(),
            mut tx: crate::Transaction<'store>,
            _: Payload<'_>,
            record: &crate::journal::Record,
            _: Decision<'_>,
        ) -> Result<(crate::Transaction<'store>, bool)> {
            let cost = WriteCost {
                operations: 2 + 3,
                bytes: 40 + 256,
            };
            if !(tx.write_cost() + cost).fits(tx.limits().write_limit()) {
                return Ok((tx, false));
            }
            for slot in 0..2u8 {
                let key = format!("op/{:04}/{slot}", record.sequence());
                tx.put(key.as_bytes(), &[slot; 10])?;
            }
            Ok((tx, true))
        }

        // First split fits 2 records (2*2 apply + 2 override deletes + 3 cursor puts = 9 ops).
        let first = journal.checkpoint_prepared(6, |_| Ok(()), apply_op_tight, |_| Ok(()))?;
        assert_eq!(first.count(), 2);
        assert_eq!(batch_head_keys(&store)?, 4);

        // Crash/reopen mid-drain: the 4 remaining overrides still guard orders 3..=6.
        drop((journal, store));
        let store = open_approved_store(dir.path(), "pool", limits.clone());
        let journal = open_pair(&store, false, |_, _, _| unreachable!())?;
        assert_eq!(batch_head_keys(&store)?, 4);
        assert_eq!((journal.last_order(), journal.projected_order()), (6, 2));
        assert_eq!(log_terms(&journal)?.len(), 4);
        // Coalesce only the accepted prefix. The rejected third record must
        // still project after restart even though it shares the same origin.
        assert!(ProjectionOrigin::new([7; 16], 2, 2)?.persisted(&store)?);
        assert!(!ProjectionOrigin::new([7; 16], 3, 3)?.persisted(&store)?);

        journal.project_through(6, |_, _, _| Ok(()))?;
        let mut drained = first.count();
        while drained < 6 {
            let cut = journal.checkpoint_prepared(6, |_| Ok(()), apply_op_tight, |_| Ok(()))?;
            assert!(cut.count() > 0);
            drained += cut.count();
        }
        assert_eq!((drained, batch_head_keys(&store)?), (6, 0));
        drop((journal, store));
        let store = open_approved_store(dir.path(), "pool", limits);
        let journal = open_pair(&store, false, |_, _, _| unreachable!())?;
        assert_eq!(
            (
                journal.last_order(),
                journal.projected_order(),
                batch_head_keys(&store)?
            ),
            (6, 6, 0)
        );
    }

    // 2. Byte-tight split: two records without override accounting fit (2 * 12144 + 256 = 24544 <=
    //    24576), while including two 27-B override deletions exceeds 24576 and must split at 1.
    {
        let dir = tempfile::tempdir()?;
        let limits = Limits {
            max_write_operations: 32,
            max_write_bytes: 6 * PAGE_BYTES,
            ..Limits::default()
        };
        let store = create_approved_store(dir.path(), "pool", 64 << 20, limits);
        let journal = open_pair(&store, true, |_, _, _| unreachable!())?;
        for order in 1..=4u64 {
            journal.append_replicated(&[
                replicated(order, order, b"keep"),
                replicated(order + 1, order, b"stale"),
            ])?;
            journal.truncate_after(order)?;
        }
        assert_eq!(batch_head_keys(&store)?, 4);
        journal.project_through(4, |_, _, _| Ok(()))?;

        let mut drained = 0usize;
        let mut splits = 0usize;
        while drained < 4 {
            let cut = journal.checkpoint_prepared(
                16,
                |_| Ok(()),
                |_, mut tx, _, record, _| {
                    // 4 puts * (8 B key + 3028 B value) = 12144 B per record (overwriting one
                    // key keeps CoW page appends within 6 * PAGE_BYTES).
                    let cost = WriteCost {
                        operations: 4 + 3,
                        bytes: 4 * (8 + 3028) + 256,
                    };
                    if !(tx.write_cost() + cost).fits(tx.limits().write_limit()) {
                        return Ok((tx, false));
                    }
                    for slot in 0..4u8 {
                        let byte = (record.sequence() as u8).wrapping_add(slot);
                        tx.put(b"byte-key", &[byte; 3028])?;
                    }
                    Ok((tx, true))
                },
                |_| Ok(()),
            )?;
            assert_eq!(cut.count(), 1);
            drained += cut.count();
            splits += 1;
        }
        assert_eq!((drained, splits, batch_head_keys(&store)?), (4, 4, 0));
    }

    Ok(())
}

/// Recovery sweeps residual overrides below the checkpoint in transactions bounded by
/// `store.limits()`, preserving live overrides above the cut.
#[test]
fn recovery_retires_residual_batch_heads_under_tight_store_limits() -> Result<()> {
    use crate::Limits;

    let dir = tempfile::tempdir()?;
    let store = create_pool(dir.path());
    let journal = open_pair(&store, true, |_, _, _| unreachable!())?;
    for order in 1..=20u64 {
        journal.append_replicated(&[replicated(order, 1, b"ok")])?;
    }
    journal.project_through(20, |_, _, _| Ok(()))?;
    assert_eq!(
        journal
            .checkpoint(20, |tx, _, _, _| Ok(tx), |_| Ok(()))?
            .count(),
        20
    );
    journal.append_replicated(&[replicated(21, 1, b"live"), replicated(22, 1, b"stale")])?;
    journal.truncate_after(21)?;
    let identity = journal.lanes[0].identity;

    // Seed 20 residual overrides (> HEAD_SCAN_PAGE = 16), then recover under op limit = 3.
    store.transaction(|tx| {
        for start in 1..=20u64 {
            tx.put(
                &identity.batch_head_key(start),
                &identity.encode_batch_head(1),
            )?;
        }
        Ok(())
    })?;
    assert_eq!(batch_head_keys(&store)?, 21);
    drop((journal, store));

    let op_tight = Limits {
        max_write_operations: 3,
        ..Limits::default()
    };
    let store = open_approved_store(dir.path(), "pool", op_tight);
    let journal = open_pair(&store, false, |_, _, _| unreachable!())?;
    assert_eq!(batch_head_keys(&store)?, 1);
    assert_eq!(log_terms(&journal)?, vec![(21, 1, b"live".to_vec())]);
    drop((journal, store));

    // Seed 1 residual override and confirm fail-closed ResourceExhausted when max_write_bytes
    // cannot hold even a single 27-byte override deletion.
    let store = reopen_pool(dir.path());
    store.transaction(|tx| tx.put(&identity.batch_head_key(1), &identity.encode_batch_head(1)))?;
    assert_eq!(batch_head_keys(&store)?, 2);
    drop(store);

    let sub_key_bytes = Limits {
        max_write_bytes: 26,
        ..Limits::default()
    };
    let store = open_approved_store(dir.path(), "pool", sub_key_bytes);
    assert!(matches!(
        open_pair(&store, false, |_, _, _| unreachable!()),
        Err(Error::ResourceExhausted(_))
    ));
    drop(store);

    // Recovering with normal limits succeeds and sweeps the remaining residual override.
    let store = reopen_pool(dir.path());
    let journal = open_pair(&store, false, |_, _, _| unreachable!())?;
    assert_eq!(batch_head_keys(&store)?, 1);
    assert_eq!(log_terms(&journal)?, vec![(21, 1, b"live".to_vec())]);
    Ok(())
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
    fn bounded_checkpoint_inside_normal_or_trimmed_batch_recovers_exact_remainder() -> Result<()> {
        for (len, kept, bound) in [
            (3, 3, 1),
            (3, 3, 2),
            (3, 3, 3),
            (3, 2, 1),
            (3, 2, 2),
            (4, 3, 1),
            (4, 3, 2),
            (4, 1, 1),
        ] {
            let dir = tempfile::tempdir()?;
            let covered = seed(dir.path(), len, kept, bound)?;
            assert_eq!(covered, bound.min(kept as usize));
            assert_recovers(dir.path(), kept < len, kept, covered as u64)?;
        }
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
    fn interrupted_trim_after_partial_checkpoint_settles_remainder() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = create_pool(dir.path());
        let journal = open_pair(&store, true, |_, _, _| unreachable!())?;
        journal.append_replicated(&[
            replicated(1, 1, b"a"),
            replicated(2, 1, b"b"),
            replicated(3, 1, b"stale-c"),
            replicated(4, 1, b"stale-d"),
        ])?;
        journal.project_through(2, |_, _, _| Ok(()))?;
        assert_eq!(
            journal
                .checkpoint(1, |tx, _, _, _| Ok(tx), |_| Ok(()))?
                .count(),
            1
        );
        journal.lanes[0].trim_after_crash_before_clear(2)?;
        drop((journal, store));
        assert_recovers(dir.path(), true, 2, 1)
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

    #[test]
    fn checkpoint_does_not_block_replicated_reads_or_projection() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = create_pool(dir.path());
        let journal = Arc::new(open_pair(&store, true, |_, _, _| unreachable!())?);
        journal.append_replicated(&[replicated(1, 1, b"a")])?;
        assert_eq!(journal.project_through(1, |_, _, _| Ok(()))?, 1);

        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let bg = Arc::clone(&journal);
        let handle = std::thread::spawn(move || {
            bg.checkpoint(
                1,
                |tx, _, _, _| {
                    entered_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                    Ok(tx)
                },
                |_| Ok(()),
            )
            .map(|cut| cut.count())
        });

        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("checkpoint should enter apply");

        // Concurrent checkpoint still reports busy while the first is in flight.
        assert!(matches!(
            journal.checkpoint(1, |tx, _, _, _| Ok(tx), |_| Ok(())),
            Err(ref err) if ApprovalJournal::is_checkpoint_busy(err)
        ));

        // Follower no-op projection, archive reads, and new projection must not stall
        // behind an in-flight checkpoint transaction.
        assert_eq!(journal.project_through(1, |_, _, _| unreachable!())?, 1);
        let read = journal.read_log(0, None, 16, usize::MAX, true)?;
        assert_eq!(read.entries.len(), 1);
        assert_eq!(read.entries[0].order, 1);

        journal.append_replicated(&[replicated(2, 1, b"b")])?;
        let mut projected = Vec::new();
        assert_eq!(
            journal.project_through(2, |_, _, decision| {
                projected.push(decision.order);
                Ok(())
            })?,
            2
        );
        assert_eq!(projected, vec![2]);

        release_tx.send(()).unwrap();
        assert_eq!(handle.join().unwrap()?, 1);
        assert_eq!(journal.pending_status()?.total, 1);
        Ok(())
    }
}
