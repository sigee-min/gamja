#![allow(
    clippy::disallowed_methods,
    clippy::disallowed_types,
    clippy::expect_used,
    clippy::unwrap_used,
    dead_code
)]
use super::*;
use contracts::controller::{VoteReply, VoteRequest};
use contracts::replication::{
    AuthorityTerm, FetchLogReply, FetchLogRequest, QuorumReplica, ReadFenceReply, ReadFenceRequest,
    ReplicaGroupId, ReplicaId, ReplicateReply, ReplicatedBatch,
};
use model::{Error, Result};
use placement::{MediaClass, TierRole, default_primary_affinity, replication::ReplicaTarget};
use std::{
    collections::BTreeMap,
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::Duration,
};
use volume::{
    Limits, Store,
    device::Group,
    journal::{
        Shard,
        approval::{ApprovalJournal, Executor, LogRead, ReplicatedRecord},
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

pub(crate) fn pattern_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed.max(1);
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

pub(crate) fn create_store(
    dir: &Path,
    name: &str,
    bytes: u64,
    limits: Limits,
) -> Result<Arc<Store>> {
    open_store_sized(&dir.join(name), bytes, true, limits)
}

pub(crate) fn open_store(dir: &Path, create: bool) -> Result<Arc<Store>> {
    open_store_sized(&dir.join("store.bin"), 64 << 20, create, Limits::default())
}

pub(crate) fn open_store_sized(
    path: &Path,
    bytes: u64,
    create: bool,
    limits: Limits,
) -> Result<Arc<Store>> {
    let store = if create {
        let group = Group::create_image(path, bytes)?;
        Store::new(group, limits)?
    } else {
        Store::open(&[path.to_path_buf()], limits)?
    };
    let backings = store
        .stable_backing_ids()?
        .expect("image store has stable backing id");
    store.approve_backings(&backings)?;
    Ok(Arc::new(store))
}

pub(crate) fn make_target_ex(
    idx: u8,
    node: &str,
    rack: Option<&str>,
    devices: &[&str],
    media_class: MediaClass,
    tier_role: TierRole,
) -> ReplicaTarget {
    ReplicaTarget {
        replica: rep_id(idx),
        pool: format!("{idx:032x}"),
        node: node.to_owned(),
        zone: None,
        rack: rack.map(str::to_owned),
        backing_devices: devices.iter().map(|d| (*d).to_owned()).collect(),
        capacity_bytes: 100 << 30,
        unavailable_bytes: 0,
        weight: 1,
        media_class,
        tier_role,
        labels: BTreeMap::new(),
        primary_affinity: default_primary_affinity(),
        draining: false,
        unhealthy: false,
    }
}

pub(crate) fn make_target(idx: u8, rack: &str) -> ReplicaTarget {
    make_target_ex(
        idx,
        &format!("node-{idx:02}"),
        Some(rack),
        &[&format!("nvme-{idx:02}")],
        MediaClass::default(),
        TierRole::default(),
    )
}

pub fn sim_offline(msg: &str) -> Error {
    Error::Io(std::io::Error::new(
        std::io::ErrorKind::ConnectionRefused,
        msg,
    ))
}

pub struct FaultyQuorumPeer {
    pub replica: ReplicaId,
    inner: Mutex<Option<Arc<dyn QuorumReplica>>>,
    offline: AtomicBool,
    delay_ms: AtomicU64,
    force_stale_term: AtomicU64,
}

impl FaultyQuorumPeer {
    pub fn new(inner: Arc<dyn QuorumReplica>) -> Arc<Self> {
        Arc::new(Self {
            replica: inner.replica_id(),
            inner: Mutex::new(Some(inner)),
            offline: AtomicBool::new(false),
            delay_ms: AtomicU64::new(0),
            force_stale_term: AtomicU64::new(0),
        })
    }

    pub fn detach(&self) {
        self.set_offline(true);
        *self.inner.lock().unwrap() = None;
    }

    pub fn set_offline(&self, v: bool) {
        self.offline.store(v, Ordering::Release);
    }

    pub fn set_delay_ms(&self, ms: u64) {
        self.delay_ms.store(ms, Ordering::Release);
    }

    pub fn set_force_stale_term(&self, term: u64) {
        self.force_stale_term.store(term, Ordering::Release);
    }

    fn inner_arc(&self) -> Result<Arc<dyn QuorumReplica>> {
        self.inner
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(|| sim_offline("simulated peer crashed/detached"))
    }

    fn check_online(&self) -> Result<Option<AuthorityTerm>> {
        if self.offline.load(Ordering::Acquire) {
            return Err(sim_offline("simulated peer offline"));
        }
        let stale = self.force_stale_term.load(Ordering::Acquire);
        Ok((stale > 0).then_some(AuthorityTerm(stale)))
    }
}

impl QuorumReplica for FaultyQuorumPeer {
    fn replica_id(&self) -> ReplicaId {
        self.replica
    }

    fn replicate_batch(&self, batch: &ReplicatedBatch) -> Result<ReplicateReply> {
        let delay = self.delay_ms.load(Ordering::Acquire);
        if delay > 0 {
            thread::sleep(Duration::from_millis(delay));
        }
        if let Some(current_term) = self.check_online()? {
            return Ok(ReplicateReply::StaleTerm { current_term });
        }
        self.inner_arc()?.replicate_batch(batch)
    }

    fn read_fence(&self, request: ReadFenceRequest) -> Result<ReadFenceReply> {
        if let Some(current_term) = self.check_online()? {
            return Ok(ReadFenceReply::StaleTerm { current_term });
        }
        self.inner_arc()?.read_fence(request)
    }

    fn request_vote(&self, request: VoteRequest) -> Result<VoteReply> {
        if let Some(current_term) = self.check_online()? {
            return Ok(VoteReply {
                term: current_term,
                granted: false,
            });
        }
        self.inner_arc()?.request_vote(request)
    }

    fn fetch_log(&self, request: FetchLogRequest) -> Result<FetchLogReply> {
        if self.offline.load(Ordering::Acquire) {
            return Err(sim_offline("simulated peer offline"));
        }
        self.inner_arc()?.fetch_log(request)
    }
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
            mutation: b"BLK1dummy".to_vec(),
            payload_hash: model::ChunkId::from_bytes(&payload),
            payload,
        }],
    }
}

#[cfg(test)]
pub(crate) use model::time::ManualClock;

/// Real embedded `volume::journal::approval` port backed by an on-disk [`Store`].
pub(crate) struct RealJournalPort {
    exec: Executor<(), (), 16>,
    pub(crate) projected: parking_lot::Mutex<Vec<(u64, u64)>>,
}

impl RealJournalPort {
    pub(crate) fn open(store: &Arc<Store>, create: bool) -> Result<Arc<Self>> {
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

    pub(crate) fn proof_read_count(&self) -> u64 {
        self.exec.proof_read_count()
    }

    /// `(order, term)` of every held entry in the real approval journal.
    pub(crate) fn history(&self) -> Vec<(u64, u64)> {
        self.read_log(0, u64::MAX, usize::MAX, usize::MAX, false)
            .expect("read_log history")
            .entries
            .into_iter()
            .map(|entry| (entry.order, entry.term))
            .collect()
    }

    /// Payload bytes of every held entry, in order.
    pub(crate) fn payloads(&self) -> Vec<Vec<u8>> {
        self.read_log(0, u64::MAX, usize::MAX, usize::MAX, true)
            .expect("read_log payloads")
            .entries
            .into_iter()
            .map(|entry| entry.payload.unwrap_or_default())
            .collect()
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
    let journal = RealJournalPort::open(&store, true)?;
    let port: Arc<dyn ApprovalApplyPort> = journal.clone();
    let archive = Arc::new(CatchupLog::open(
        dir.to_path_buf(),
        store,
        DEFAULT_MAX_CATCHUP_BYTES,
    )?);
    Ok((journal, ReplicatedLog::new(group, replica, &port, archive)?))
}
