use super::*;
use crate::{
    Store,
    device::{FaultAction, FaultInjection},
    journal::{
        Shard,
        tests::{create_pool, reopen_pool},
    },
    test_support::inject_store_fault,
};
use std::sync::Arc;

pub(super) fn open_pair(
    store: &Arc<Store>,
    create: bool,
    f: impl FnMut(Payload<'_>, &crate::journal::Record, Decision<'_>) -> Result<()>,
) -> Result<ApprovalJournal> {
    let container = store.block_container();
    let [a, b] = [0, 1].map(|i| {
        if create {
            Shard::create_embedded(container, store.clone(), i)
        } else {
            Shard::open_embedded(container, store.clone(), i, true)
        }
    });

    ApprovalJournal::recover(
        [a?, b?],
        Box::new(|store, d, _, _| {
            RecordPages::local(store, d, Default::default(), true, vec![(b"k", Some(1))])
        }),
        f,
    )
}

macro_rules! replicated {
    ($order:expr,$term:expr,$body:expr) => {
        ReplicatedRecord {
            order: $order,
            epoch: 1,
            term: $term,
            origin_incarnation: [7; 16],
            origin_sequence: $order,
            mutation: &Decision::bind($body, $body, [7; 16], $order, $term, 1)?,
            payload: $body,
        }
    };
}

fn log_terms(journal: &ApprovalJournal) -> Result<Vec<(u64, u64, Vec<u8>)>> {
    Ok(journal
        .read_log(0, None, usize::MAX, usize::MAX, true)?
        .entries
        .into_iter()
        .map(|entry| (entry.order, entry.term, entry.payload.unwrap_or_default()))
        .collect())
}

fn batch_head_keys(store: &Store) -> Result<usize> {
    // This fixture permits at most one override. A second row already disproves it.
    Ok(store
        .scan_prefix(b"\x80volume/shard-hd/", None, 2)?
        .entries
        .len())
}

fn checkpoint_committed(journal: &ApprovalJournal) -> Result<usize> {
    Ok(journal
        .checkpoint(16, |tx, _, _, _| Ok(tx), |_| Ok(()))?
        .count())
}

/// A divergent uncommitted tail is removed (even from the middle of one publication batch) and
/// replaced by the new leader's entries; the committed prefix is immutable and survives a crash.
#[test]
fn replicated_log_divergent_suffix_truncates_mid_batch_and_survives_reopen() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = create_pool(dir.path());
    let journal = open_pair(&store, true, |_, _, _| unreachable!())?;
    let limit = store.limits().max_write_waiters;
    let node = store.create_node_journal_admission(limit, std::time::Duration::ZERO)?;
    store.attach_node_journal_admission(node)?;
    let busy = |i: usize| journal.lanes[i].append(b"busy");
    let held = [busy(0)?, busy(1)?];
    let pending = replicated!(1, 1, b"a");
    let before_ms = model::time::now_ms() + 50;
    let refusal = journal.append_replicated(&[pending]).unwrap_err();
    assert!(matches!(refusal, Error::ResourceExhausted(_)));
    assert_eq!(journal.last_order(), 0);
    assert!(model::time::now_ms() >= before_ms);
    drop(held);
    // One publication batch holding orders 1..=3, all written in deposed term 1.
    journal.append_replicated(&[
        replicated!(1, 1, b"a"),
        replicated!(2, 1, b"stale-b"),
        replicated!(3, 1, b"stale-c"),
    ])?;
    assert_eq!((journal.last_order(), journal.projected_order()), (3, 0));
    assert_eq!(journal.visible_sequences(), [0, 0]);
    journal.append_replicated(&[replicated!(1, 1, b"a")])?;
    let changed = Decision::bind(b"a", b"a", [8; 16], 1, 1, 1)?;
    let mut retry = replicated!(1, 1, b"a");
    retry.mutation = &changed;
    assert!(journal.append_replicated(&[retry]).is_err());

    let mut projected = Vec::new();
    journal.project_through(1, |_, _, decision| {
        projected.push(decision.order);
        Ok(())
    })?;
    assert_eq!((projected, journal.projected_order()), (vec![1], 1));
    assert!(matches!(journal.truncate_after(0), Err(Error::Conflict(_))));

    journal.truncate_after(1)?;
    assert_eq!((journal.last_order(), journal.last_term()), (1, 1));
    journal.append_replicated(&[replicated!(2, 2, b"b"), replicated!(3, 2, b"c")])?;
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
        journal.append_replicated(
            &[
                replicated!(1, 1, b"a"),
                replicated!(2, 1, b"b"),
                replicated!(3, 1, b"c"),
                replicated!(4, 1, b"d"),
            ][..len as usize],
        )?;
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
        journal.append_replicated(&[replicated!(kept + 1, 2, b"next")])?;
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
                replicated!(1, 1, b"a"),
                replicated!(2, 1, b"b"),
                replicated!(3, 1, b"c"),
                replicated!(4, 1, b"stale-d"),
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

fn whole(key: u64, write: bool) -> [Access<u64>; 1] {
    [Access {
        resource: key,
        start: 0,
        end: 1,
        write,
    }]
}

fn data(service: Service, owner: u64) -> Charge {
    Charge {
        service: Some(service),
        owner,
        bytes: 1,
    }
}

/// Every order of arrival, activation, decision, dispatch, completion and
/// abandonment of a few entries: something can always move, conflicting entries
/// run in arrival order, and every entry leaves exactly once.
#[test]
fn every_schedule_order_progresses_and_keeps_arrival_order() -> Result<()> {
    // (key, write, starts as a barrier that becomes a decision)
    const SPECS: [(u64, bool, bool); 5] = [
        (1, true, false),
        (1, true, true),
        (1, false, false),
        (2, true, true),
        (1, true, false),
    ];
    #[derive(Clone, Copy, Eq, Hash, PartialEq, Debug)]
    enum Step {
        Arrive(usize),
        Activate(usize),
        Decide(usize),
        Prepare(usize),
        Dispatch,
        Finish(usize),
        Cancel(usize),
        LetGo(usize),
    }
    #[derive(Clone, Copy, Eq, Hash, PartialEq)]
    enum At {
        Absent,
        Waiting,
        Active,
        Preparing,
        Prepared,
        Running,
        Settling,
        Gone,
    }
    type Small = Schedule<[Access<u64>; 1], usize, 8>;
    /// The schedule, each entry's state, the barriers still held, arrival order.
    type Seen = (Small, [At; 5], [bool; 5], Vec<usize>);
    fn replay(path: &[Step]) -> Result<Seen> {
        let mut schedule = Schedule::new(0, 16)?;
        let (mut at, mut arrived) = ([At::Absent; 5], Vec::new());
        let (mut receipts, mut held) = ([None; 5], [false; 5]);
        for step in path {
            match *step {
                Step::Arrive(i) => {
                    let (key, write, barrier) = SPECS[i];
                    let footprint = whole(key, write);
                    let charge = data(Service::Object, 0);
                    receipts[i] = Some(if barrier {
                        at[i] = At::Waiting;
                        schedule.register_barrier_waiting(footprint, charge)?
                    } else {
                        at[i] = At::Preparing;
                        schedule.register_canonical(footprint, charge)?
                    });
                    arrived.push(i);
                }
                Step::Activate(i) => {
                    assert!(schedule.try_activate_barrier(receipts[i].unwrap())?);
                    at[i] = At::Active;
                }
                Step::Decide(i) => {
                    schedule.convert(receipts[i].unwrap())?;
                    (at[i], held[i]) = (At::Preparing, true);
                }
                Step::Prepare(i) => {
                    schedule.prepare(receipts[i].unwrap(), i, false)?;
                    at[i] = At::Prepared;
                }
                Step::Dispatch => {
                    for (_, i) in schedule.take_mutation_batch(8) {
                        at[i] = At::Running;
                    }
                }
                Step::Finish(i) => {
                    schedule.finish(receipts[i].unwrap())?;
                    assert!(schedule.finish(receipts[i].unwrap()).is_err());
                    at[i] = if held[i] { At::Settling } else { At::Gone };
                }
                Step::Cancel(i) => {
                    schedule.cancel(receipts[i].unwrap())?;
                    assert!(schedule.cancel(receipts[i].unwrap()).is_err());
                    (at[i], held[i]) = (At::Gone, false);
                }
                Step::LetGo(i) => {
                    schedule.let_go(receipts[i].unwrap())?;
                    held[i] = false;
                    if at[i] == At::Settling {
                        at[i] = At::Gone;
                    }
                }
            }
        }
        Ok((schedule, at, held, arrived))
    }
    let conflict = |a: usize, b: usize| SPECS[a].0 == SPECS[b].0 && (SPECS[a].1 || SPECS[b].1);
    let mut seen = std::collections::HashSet::new();
    let mut open = vec![Vec::new()];
    while let Some(path) = open.pop() {
        let (schedule, at, held, arrived) = replay(&path)?;
        if !seen.insert((at, held, arrived.clone())) {
            continue;
        }
        let mut next = Vec::new();
        for (order, &i) in arrived.iter().enumerate() {
            let first = arrived[..order]
                .iter()
                .all(|&j| at[j] == At::Gone || !conflict(i, j));
            if matches!(at[i], At::Active | At::Running | At::Settling) {
                assert!(first, "entry {i} overtook a conflicting one");
            }
            match at[i] {
                At::Waiting if first => next.push(Step::Activate(i)),
                At::Active => next.extend([Step::Decide(i), Step::Finish(i)]),
                At::Preparing => next.push(Step::Prepare(i)),
                At::Running => next.push(Step::Finish(i)),
                _ => {}
            }
            if held[i] {
                next.push(Step::LetGo(i));
            }
        }
        if schedule.ready != 0 {
            next.push(Step::Dispatch);
        }
        let live = arrived.iter().any(|&i| at[i] != At::Gone);
        assert!(!live || !next.is_empty(), "nothing can move");
        assert_eq!(schedule.active.count_ones() as usize, {
            arrived.iter().filter(|&&i| at[i] != At::Gone).count()
        });
        for (i, state) in at.iter().enumerate() {
            if *state == At::Absent {
                next.push(Step::Arrive(i));
            } else if matches!(state, At::Waiting | At::Preparing | At::Prepared) {
                next.push(Step::Cancel(i));
            }
        }
        open.extend(
            next.into_iter()
                .map(|step| [path.as_slice(), &[step]].concat()),
        );
    }
    assert!(seen.len() > 10_000, "{}", seen.len());
    Ok(())
}

#[test]
fn one_owner_or_service_leaves_room_for_others_and_for_control() -> Result<()> {
    let mut schedule = Schedule::<[Access<u64>; 1], (), 64>::new(0, 16)?;
    let mut key = 0;
    let mut fill = |schedule: &mut Schedule<[Access<u64>; 1], (), 64>, charge| {
        let mut held = Vec::new();
        loop {
            key += 1;
            match schedule.register_canonical(whole(key, true), charge) {
                Ok(receipt) => held.push(receipt),
                Err(_) => return held,
            }
        }
    };
    let first = fill(&mut schedule, data(Service::Object, 1));
    assert_eq!(first.len(), 40);
    assert_eq!(fill(&mut schedule, data(Service::Object, 2)).len(), 8);
    assert_eq!(fill(&mut schedule, data(Service::Keyed, 3)).len(), 8);
    assert_eq!(fill(&mut schedule, Charge::CONTROL).len(), 8);
    for receipt in first {
        schedule.cancel(receipt)?;
    }
    // One owner spread over services still leaves room for another owner.
    // The large unit keeps the byte limits out of it.
    for services in [
        &[Service::Object, Service::Keyed][..],
        &[Service::Files, Service::Block, Service::Keyed],
    ] {
        let mut spread = Schedule::<[Access<u64>; 1], (), 64>::new(0, 1024)?;
        let (last, first) = services.split_last().expect("services");
        for (at, &service) in first.iter().enumerate() {
            for key in 0..20 {
                spread.register_canonical(whole(at as u64 * 20 + key, true), data(service, 1))?;
            }
        }
        assert_eq!(
            fill(&mut spread, data(*last, 1)).len(),
            48 - 20 * first.len()
        );
        assert_eq!(fill(&mut spread, data(Service::Object, 2)).len(), 8);
        assert_eq!(fill(&mut spread, Charge::CONTROL).len(), 8);
    }
    // Bytes: one owner holds three largest requests, all data four.
    let large = |owner| Charge {
        bytes: 16,
        ..data(Service::Block, owner)
    };
    let mut bytes = Schedule::<[Access<u64>; 1], (), 64>::new(0, 16)?;
    assert_eq!(fill(&mut bytes, large(1)).len(), 3);
    assert_eq!(fill(&mut bytes, large(2)).len(), 1);
    Ok(())
}
