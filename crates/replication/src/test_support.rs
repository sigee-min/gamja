#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
use super::*;
use contracts::replication::{AuthorityTerm, ReplicaGroupId, ReplicaId, ReplicatedBatch};
use model::Result;
use std::{path::Path, sync::Arc};
use volume::{
    Limits, Store,
    device::Group,
    journal::{
        Shard,
        approval::{ApprovalJournal, Executor, LogRead, RecordPages, ReplicatedRecord},
    },
};

pub(crate) fn id16(n: u8) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[15] = n;
    b
}

pub(crate) fn rep_id(n: u8) -> ReplicaId {
    ReplicaId(id16(n))
}

pub(crate) fn grp_id(n: u8) -> ReplicaGroupId {
    ReplicaGroupId(id16(n))
}

pub(crate) fn create_store(
    dir: &Path,
    name: &str,
    bytes: u64,
    limits: Limits,
) -> Result<Arc<Store>> {
    let path = dir.join(name);
    let group = Group::create_image(&path, bytes)?;
    let store = Store::new(group, limits)?;
    let backings = store
        .stable_backing_ids()?
        .expect("image store has stable backing id");
    store.approve_backings(&backings)?;
    Ok(Arc::new(store))
}

pub(crate) fn dummy_batch(
    group: ReplicaGroupId,
    term: u64,
    order: u64,
    prev_term: u64,
    payload: bytes::Bytes,
) -> ReplicatedBatch {
    ReplicatedBatch {
        group,
        term: AuthorityTerm(term),
        leader: rep_id(1),
        prev_order: order - 1,
        prev_term: AuthorityTerm(prev_term),
        entry_term: AuthorityTerm(term),
        leader_commit: order,
        entries: vec![contracts::replication::ReplicatedEntry {
            shard_id: 0,
            order,
            epoch: 1,
            origin_incarnation: [1; 16],
            origin_sequence: order,
            mutation: volume::journal::approval::Decision::bind(
                b"BLK1dummy",
                &payload,
                [1; 16],
                order,
                term,
                0,
            )
            .unwrap(),
            payload_hash: model::ChunkId::from_bytes(&payload),
            payload,
        }],
    }
}

/// Real embedded `volume::journal::approval` port backed by an on-disk [`Store`].
pub(crate) struct RealJournalPort {
    exec: Executor<(), (), 16>,
    pub(crate) projected: parking_lot::Mutex<Vec<(u64, u64)>>,
}

impl RealJournalPort {
    pub(crate) fn open(store: &Arc<Store>) -> Result<Arc<Self>> {
        let container = store.block_container();
        let shards = [
            Shard::create_embedded(container, store.clone(), 0)?,
            Shard::create_embedded(container, store.clone(), 1)?,
        ];

        let journal = ApprovalJournal::recover(
            shards,
            Box::new(|store, d, _, _| {
                RecordPages::local(store, d, Default::default(), true, vec![])
            }),
            |_, _, _| Ok(()),
        )?;
        let exec = Executor::new(journal)?;
        Ok(Arc::new(Self {
            exec,
            projected: Default::default(),
        }))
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

/// A replicated log over a real embedded [`RealJournalPort`] and archive in `dir`.
pub(crate) fn real_log(
    dir: &Path,
    store: Arc<Store>,
    group: ReplicaGroupId,
    replica: ReplicaId,
) -> Result<(Arc<RealJournalPort>, Arc<ReplicatedLog>)> {
    let journal = RealJournalPort::open(&store)?;
    let port: Arc<dyn ApprovalApplyPort> = journal.clone();
    let archive = Arc::new(CatchupLog::open(
        dir.to_path_buf(),
        store,
        DEFAULT_MAX_CATCHUP_BYTES,
    )?);
    Ok((journal, ReplicatedLog::new(group, replica, &port, archive)?))
}
