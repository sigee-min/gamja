//! Integration tests for cursor-aware approval journal archive extension in [`ReplicatedLog`].

use crate::{
    ApprovalApplyPort, CatchupLog, DEFAULT_MAX_CATCHUP_BYTES, ReplicatedLog,
    test_support::{grp_id, rep_id},
};
use contracts::replication::AuthorityTerm;
use model::{Error, Result};
use std::{path::Path, sync::Arc};
use volume::{
    Limits, Store,
    device::Group,
    journal::{
        Shard,
        approval::{ApprovalJournal, Executor, LogRead, ReplicatedRecord},
    },
};

pub(super) struct RealJournalPort {
    exec: Executor<(), (), 16>,
    pub(super) projected: parking_lot::Mutex<Vec<(u64, u64)>>,
}

impl RealJournalPort {
    pub(super) fn open(store: &Arc<Store>, create: bool) -> Result<Arc<Self>> {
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
        let journal = ApprovalJournal::recover(shards, |_, _, _| Ok(()))?;
        let exec = Executor::new(journal)?;
        Ok(Arc::new(Self {
            exec,
            projected: Default::default(),
        }))
    }

    pub(super) fn proof_read_count(&self) -> u64 {
        self.exec.proof_read_count()
    }
}

impl ApprovalApplyPort for RealJournalPort {
    fn last_order(&self) -> u64 {
        self.exec.last_order()
    }

    fn last_term(&self) -> u64 {
        self.exec.last_term()
    }

    fn projected_order(&self) -> u64 {
        self.exec.projected_order()
    }

    fn append_replicated_batch(&self, records: &[ReplicatedRecord<'_>]) -> Result<usize> {
        self.exec.append_replicated(records)
    }

    fn append_barrier(&self, term: u64) -> Result<u64> {
        self.exec.append_barrier(term)
    }

    fn project_through(&self, order: u64) -> Result<u64> {
        self.exec.project_through(order, |_, _, d| {
            self.projected.lock().push((d.order, d.term));
            Ok(())
        })
    }

    fn truncate_after(&self, order: u64) -> Result<()> {
        self.exec.truncate_after(order)
    }

    fn read_log(
        &self,
        after_order: u64,
        through: u64,
        max_entries: usize,
        max_payload_bytes: usize,
        with_payload: bool,
    ) -> Result<LogRead> {
        self.exec.read_log(
            after_order,
            None,
            volume::journal::approval::LogReadLimit {
                entries: max_entries,
                through,
            },
            max_payload_bytes,
            with_payload,
        )
    }

    fn term_at(&self, order: u64) -> Result<Option<u64>> {
        self.exec.term_at(order)
    }

    fn checkpoint_batch_limit(&self) -> usize {
        32
    }

    fn checkpoint(&self, maximum: usize) -> Result<usize> {
        Ok(self
            .exec
            .checkpoint(maximum, |tx, _, _, _| Ok(tx), |_| Ok(()))?
            .count())
    }

    fn notify_checkpoint_if_needed(&self) {}
}

pub(super) fn open_store(path: &Path, create: bool) -> Result<Arc<Store>> {
    let store_path = path.join("store.bin");
    let limits = Limits::default();
    let store = if create {
        let group = Group::create_image(&store_path, 64 << 20)?;
        Store::new(group, limits)?
    } else {
        Store::open(&[store_path], limits)?
    };
    let backings = store
        .stable_backing_ids()?
        .expect("image store has stable backing id");
    store.approve_backings(&backings)?;
    Ok(Arc::new(store))
}

pub(super) fn append_entries(
    port: &RealJournalPort,
    start_order: u64,
    count: u64,
    term: u64,
    payload_len: usize,
) -> Result<()> {
    let incarnation = [0xA5; 16];
    let payloads: Vec<Vec<u8>> = (start_order..start_order + count)
        .map(|order| {
            let mut buf = vec![(order % 251) as u8; payload_len.max(8)];
            buf[..8].copy_from_slice(&order.to_be_bytes());
            buf
        })
        .collect();
    for chunk_start in (0..payloads.len()).step_by(8) {
        let chunk_end = (chunk_start + 8).min(payloads.len());
        let records: Vec<ReplicatedRecord<'_>> = (chunk_start..chunk_end)
            .map(|idx| {
                let order = start_order + idx as u64;
                ReplicatedRecord {
                    order,
                    epoch: 1,
                    term,
                    origin_incarnation: incarnation,
                    origin_sequence: order,
                    mutation: b"kv-put",
                    payload: &payloads[idx],
                }
            })
            .collect();
        port.append_replicated_batch(&records)?;
    }
    Ok(())
}

pub(super) fn collect_archived_cursors(
    archive: &CatchupLog,
    total: u64,
) -> Result<Vec<(u64, u64)>> {
    let mut after = 0u64;
    let mut out = Vec::new();
    while after < total {
        let slice = archive.fetch(after, 16, usize::MAX)?;
        assert!(!slice.batches.is_empty(), "archive missing after {after}");
        for batch in slice.batches {
            for entry in batch.entries {
                out.push((entry.order, batch.entry_term.get()));
                after = entry.order;
            }
        }
    }
    Ok(out)
}

#[test]
fn archive_extension_same_term_tail_visits_bounded_proofs() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = open_store(dir.path(), true)?;
    let journal = RealJournalPort::open(&store, true)?;
    let archive = Arc::new(CatchupLog::open(
        dir.path().join("catchup"),
        store.clone(),
        DEFAULT_MAX_CATCHUP_BYTES,
    )?);
    let port: Arc<dyn ApprovalApplyPort> = journal.clone();
    let log = ReplicatedLog::new(grp_id(1), rep_id(1), &port, archive.clone())?;

    // Hold a 48-entry same-term tail with checkpoint fixed at 0 and interleave archive extension
    // with projection in 12 frames of 4 (matching follower commit_through), measuring archive proof
    // reads separately from projection reads.
    let total = 48u64;
    append_entries(&journal, 1, total, 1, 64)?;
    let mut reads_during_archive = 0u64;
    for step in (4..=total).step_by(4) {
        let reads_before = journal.proof_read_count();
        assert_eq!(log.archive_through(step)?, step);
        reads_during_archive += journal.proof_read_count() - reads_before;
        assert_eq!(journal.project_through(step)?, step);
    }
    assert_eq!(journal.projected_order(), total);

    // Without cursor resumption and archive-first prev_term, 12 incremental frames over 48 entries
    // perform ~576+ proof visits (quadratic). With cursor resumption, each proof is visited O(1) times.
    assert!(
        reads_during_archive <= total * 2,
        "expected bounded proof visits (<= {}), got {reads_during_archive}",
        total * 2
    );

    let archived = collect_archived_cursors(&archive, total)?;
    let authoritative: Vec<(u64, u64)> = journal
        .read_log(0, u64::MAX, usize::MAX, usize::MAX, false)?
        .entries
        .into_iter()
        .map(|entry| (entry.order, entry.term))
        .collect();
    assert_eq!(archived, authoritative);
    for order in 1..=total {
        assert_eq!(log.term_at(order)?, Some(AuthorityTerm(1)));
    }
    Ok(())
}

#[test]
fn archive_extension_term_boundary_checkpoint_restart_and_leader_change() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let catchup_dir = dir.path().join("catchup");
    let group = grp_id(2);
    let replica = rep_id(1);

    {
        let store = open_store(dir.path(), true)?;
        let journal = RealJournalPort::open(&store, true)?;
        let archive = Arc::new(CatchupLog::open(
            catchup_dir.clone(),
            store.clone(),
            DEFAULT_MAX_CATCHUP_BYTES,
        )?);
        let port: Arc<dyn ApprovalApplyPort> = journal.clone();
        let log = ReplicatedLog::new(group, replica, &port, archive.clone())?;

        // Held tail spanning 3 terms with checkpoint fixed at 0.
        append_entries(&journal, 1, 12, 1, 64)?;
        append_entries(&journal, 13, 12, 2, 64)?;
        append_entries(&journal, 25, 12, 3, 64)?;

        let reads_before = journal.proof_read_count();
        assert_eq!(log.archive_through(10)?, 10);
        assert_eq!(log.archive_through(20)?, 20);
        assert_eq!(log.archive_through(36)?, 36);
        let reads_during_archive = journal.proof_read_count() - reads_before;
        assert!(
            reads_during_archive <= 36 * 2,
            "expected bounded proof visits across term boundaries (<= 72), got {reads_during_archive}"
        );

        // Preserve archive-before-projection, then checkpoint the projected prefix.
        assert_eq!(journal.projected_order(), 0);
        assert_eq!(log.commit_through(20)?, 20);
        assert_eq!(journal.checkpoint(20)?, 20);
        assert_eq!(archive.last_order(), 36);

        // Append uncommitted tail in term 3, then simulate leader change to term 4.
        append_entries(&journal, 37, 8, 3, 64)?;
        assert!(log.truncate_after(35).is_err());
        log.truncate_after(36)?;
        let (barrier_prev, barrier) = log.append_barrier(AuthorityTerm(4))?;
        assert_eq!((barrier_prev.order, barrier.order), (36, 37));
        append_entries(&journal, 38, 8, 4, 64)?;
        assert_eq!(log.commit_through(45)?, 45);
    }

    // Restart: reopen Store, ApprovalJournal, CatchupLog, and ReplicatedLog.
    let store = open_store(dir.path(), false)?;
    let journal = RealJournalPort::open(&store, false)?;
    let archive = Arc::new(CatchupLog::open(
        catchup_dir,
        store.clone(),
        DEFAULT_MAX_CATCHUP_BYTES,
    )?);
    let port: Arc<dyn ApprovalApplyPort> = journal.clone();
    let log = ReplicatedLog::new(group, replica, &port, archive.clone())?;
    assert_eq!(archive.last_order(), 45);

    append_entries(&journal, 46, 7, 5, 64)?;
    assert_eq!(log.commit_through(52)?, 52);

    let mut expected = Vec::new();
    for order in 1..=52u64 {
        let term = match order {
            1..=12 => 1,
            13..=24 => 2,
            25..=36 => 3,
            37..=45 => 4,
            46..=52 => 5,
            _ => unreachable!(),
        };
        expected.push((order, term));
        assert_eq!(
            log.term_at(order)?,
            Some(AuthorityTerm(term)),
            "term mismatch at order {order}"
        );
    }
    let archived = collect_archived_cursors(&archive, 52)?;
    assert_eq!(archived, expected);
    Ok(())
}

#[test]
fn archive_through_fails_closed_when_empty_archive_target_is_below_checkpoint() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = open_store(dir.path(), true)?;
    let journal = RealJournalPort::open(&store, true)?;
    let archive = Arc::new(CatchupLog::open(
        dir.path().join("catchup"),
        store.clone(),
        DEFAULT_MAX_CATCHUP_BYTES,
    )?);
    let port: Arc<dyn ApprovalApplyPort> = journal.clone();
    let log = ReplicatedLog::new(grp_id(3), rep_id(1), &port, archive.clone())?;

    // Checkpoint through order 8 while order 9 stays held and the replicated archive is still empty.
    append_entries(&journal, 1, 9, 1, 64)?;
    assert_eq!(journal.project_through(8)?, 8);
    assert_eq!(journal.checkpoint(8)?, 8);
    assert_eq!(archive.last_order(), 0);

    // Archiving through a target at or below the checkpoint must fail closed rather than spinning.
    assert!(matches!(log.archive_through(5), Err(Error::Corruption(_))));
    assert!(matches!(log.archive_through(8), Err(Error::Corruption(_))));
    assert_eq!(archive.last_order(), 0);

    // Archiving through the held order above the checkpoint still succeeds.
    assert_eq!(log.archive_through(9)?, 9);
    assert_eq!(archive.last_order(), 9);
    Ok(())
}
