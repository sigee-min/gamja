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
