use super::*;
use crate::{
    CommitGuards, Store,
    device::{FaultAction, FaultInjection},
    journal::{
        SLOTS, Shard,
        tests::{create_pool, reopen_pool},
    },
    test_support::inject_store_fault,
};
use std::sync::Arc;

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

/// A divergent uncommitted tail is removed (even from the middle of one publication batch) and
/// replaced by the new leader's entries; the committed prefix is immutable and survives a crash.
#[test]
fn replicated_log_divergent_suffix_truncates_mid_batch_and_survives_reopen() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = create_pool(dir.path());
    let journal = open_pair(&store, true, |_, _, _| unreachable!())?;
    // One publication batch holding orders 1..=3, all written in deposed term 1.
    let entries = [
        replicated(1, 1, b"a"),
        replicated(2, 1, b"stale-b"),
        replicated(3, 1, b"stale-c"),
    ];
    journal.append_replicated(&entries, &mut CommitGuards::new())?;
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
    let entries = [replicated(2, 2, b"b"), replicated(3, 2, b"c")];
    journal.append_replicated(&entries, &mut CommitGuards::new())?;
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
        let batch: Vec<_> = (1..=len)
            .map(|order| replicated(order, 1, PAYLOADS[order as usize - 1]))
            .collect();
        journal.append_replicated(&batch, &mut CommitGuards::new())?;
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
        let entries = [replicated(kept + 1, 2, b"next")];
        journal.append_replicated(&entries, &mut CommitGuards::new())?;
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
            let entries = [
                replicated(1, 1, b"a"),
                replicated(2, 1, b"b"),
                replicated(3, 1, b"c"),
                replicated(4, 1, b"stale-d"),
            ];
            journal.append_replicated(&entries, &mut CommitGuards::new())?;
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

struct Handed(bool);
impl crate::CommitGuard for Handed {
    fn hand_over(&mut self) {
        self.0 = true;
    }
}

#[test]
fn replicated_append_takes_its_owner_only_when_it_writes() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = create_pool(dir.path());
    let journal = open_pair(&store, true, |_, _, _| unreachable!())?;
    // A batch without payload bytes takes another write path.
    for (order, empty) in [(1, false), (2, true)] {
        let mut held = Handed(false);
        let gap = journal.append_replicated(&[replicated(9, 1, b"gap")], &mut held);
        assert!(gap.is_err() && !held.0);
        let mut record = replicated(order, 1, b"a");
        if empty {
            record.payload = &[];
        }
        journal.append_replicated(&[record], &mut held)?;
        assert!(held.0);
    }
    Ok(())
}
