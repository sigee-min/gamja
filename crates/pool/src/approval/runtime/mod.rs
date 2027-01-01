//! Request ownership and worker handoff for the shared approval Store.

mod block;
mod checkpoint;
mod dispatch;
mod handles;
mod quorum;
pub use quota::PublicationCut;
mod quota;

pub use block::{Block, BlockWrite};
pub(crate) use dispatch::{EncodedDecision, PreparedPayload, PreparedWrite, Reference};
pub use handles::Completion;
pub(super) use handles::refuse_system_dataset;

use super::Footprint;
use crate::{Files, Pool, SharedPool, block as pool_block};
use checkpoint::CheckpointSync;
use contracts::{
    admission::Credit,
    block::{Access, Attachment, VolumeId},
    routing::{OwnerEpoch, ShardId},
    slab::forward::{CLOSED_KEY, MoveLedger},
};
use model::{
    DatasetId, Error, OrderedMutex, PutOutcome, Result,
    io::{
        Class,
        trace::{Span, Trace},
    },
};
#[allow(clippy::disallowed_types)]
// Paired with std::sync::Condvar + fail-closed checkpoint poison fence.
use std::{
    ops::Deref,
    path::PathBuf,
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicU32, Ordering},
    },
    time::Duration,
};
use tokio::sync::oneshot;
use volume::{
    Limits,
    budget::MemoryLease,
    journal::approval::{
        BarrierGuard, Charge, LogRead, LogReadCursor, LogReadLimit, PendingStatus,
        ProjectionOrigin, ReplicatedRecord,
    },
};

const SLOTS: usize = 64;
type Prepare = dyn FnOnce(
        &Pool,
        &super::slot_window::ProjectionWindow,
        &volume::journal::approval::BatchPublication<'_>,
        usize,
    ) -> Result<PreparedWrite>
    + Send;

pub enum Outcome {
    Complete,
    Object(Box<PutOutcome>),
}

pub(in crate::approval) enum Action {
    Block(pool_block::approval::StagedWrite),
    Flush(Arc<pool_block::NativeBlockShard>, Access),
    Control(
        Arc<pool_block::NativeBlockShard>,
        VolumeId,
        OwnerEpoch,
        Control,
    ),
    Storage(Class, Box<Prepare>),
    FileCommit(Arc<Files>, u64, u64, u32),
    TableKvBatch(
        u64,
        crate::approval::table_kv::ValidatedTableKvBatch,
        Arc<std::sync::OnceLock<Option<u64>>>,
    ),
}

pub(in crate::approval) enum Control {
    Create(u64),
    Grant(Attachment),
    Revoke(Attachment),
    Delete,
}

impl Action {
    fn class(&self) -> Class {
        match self {
            Self::Block(..) | Self::Flush(..) => Class::Block,
            Self::Control(..) => Class::Control,
            Self::FileCommit(..) => Class::Nfs,
            Self::Storage(class, _) => *class,
            Self::TableKvBatch(_, batch, _) => batch.class,
        }
    }
}

struct Reply {
    sender: oneshot::Sender<Result<Outcome>>,
    _credit: Option<Credit>,
    _memory: MemoryLease,
}

pub(crate) struct Job {
    ticket: replication::lane::Ticket,
    action: Action,
    trace: Option<Arc<Trace>>,
    queued: Option<Span>,
    reply: Reply,
}

/// Guard keeping a drained bound Pool and its journal segment readers alive
/// until offline maintenance (`replace_device` / `evacuation::remove`) finishes.
pub struct DrainedShared {
    bound: SharedPool<Job, SLOTS>,
    generation: u64,
}

impl DrainedShared {
    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn pool(&self) -> &Pool {
        &self.bound.pool
    }
}

impl Deref for DrainedShared {
    type Target = Pool;

    fn deref(&self) -> &Pool {
        &self.bound.pool
    }
}

/// Decoded payload and identity of a committed `GJS1` secondary-shard decision forwarded from Shard 0.
pub struct RoutedShardEntry<'a> {
    pub epoch: u64,
    pub term: u64,
    pub origin_incarnation: [u8; 16],
    pub origin_sequence: u64,
    pub mutation: &'a [u8],
    pub payload: &'a [u8],
}

/// Callback installed on Shard 0's [`Runtime`] to project committed `GJS1` entries onto secondary shards.
pub type ShardProjectHook = Arc<dyn Fn(u32) -> Result<Arc<Runtime>> + Send + Sync>;

pub(crate) type TenantOf = Arc<dyn Fn(DatasetId) -> Option<u64> + Send + Sync>;

/// Observes the committed KV operations of a replicated table mutation after they become visible.
pub type TableKvProjectObserver = Arc<dyn Fn(&[volume::KvOp<'_>]) + Send + Sync>;

const CHECKPOINT_SIGNAL_LOCK_LEVEL: u8 = 6;

/// The server supplies its bounded mutation workers and checkpoint worker.
pub struct Runtime {
    membership: std::sync::OnceLock<Arc<dyn Fn() -> Result<()> + Send + Sync>>,
    /// The tenant a dataset's decisions are charged to, where a catalog is mounted.
    tenants: std::sync::OnceLock<TenantOf>,
    /// Every shard runtime of this node's router, this one included.
    node: std::sync::OnceLock<Vec<std::sync::Weak<Runtime>>>,
    pub(crate) bound: SharedPool<Job, SLOTS>,
    pub(super) table_acquisitions: super::acquisition::TableRecovery,
    shard_id: AtomicU32,
    pub(crate) branch_writer: crate::microstore::BranchWriter,
    routed_apply_lock: parking_lot::Mutex<()>,
    checkpoint_signal: OrderedMutex<CHECKPOINT_SIGNAL_LOCK_LEVEL, bool>,
    #[cfg(feature = "test-raw-store")]
    background_gate: parking_lot::Mutex<()>,
    checkpoint_wakeup: Condvar,
    #[allow(clippy::disallowed_types)]
    // Paired with std::sync::Condvar + fail-closed checkpoint poison fence.
    checkpoint_sync: Mutex<CheckpointSync>,
    checkpoint_done: Condvar,
    lane: Arc<replication::lane::Lane>,
}

impl Runtime {
    #[cfg(feature = "test-raw-store")]
    pub fn pause_background_checkpoint(&self) -> parking_lot::MutexGuard<'_, ()> {
        self.background_gate.lock()
    }

    pub fn background_checkpoint(&self, maximum: usize) -> Result<usize> {
        #[cfg(feature = "test-raw-store")]
        let _gate = self.pause_background_checkpoint();
        self.try_checkpoint(maximum)
    }

    pub fn open(paths: &[PathBuf], limits: Limits) -> Result<Arc<Self>> {
        let runtime = Self::from_shared_pool(Pool::open_shared(paths, limits)?)?;
        runtime.set_shard_id(0);
        Ok(runtime)
    }

    pub(crate) fn from_shared_pool(bound: SharedPool<Job, SLOTS>) -> Result<Arc<Self>> {
        let has_recovered_pending = !bound.shared.executor.pending_status()?.is_empty();
        let runtime = Arc::new(Self {
            bound,
            table_acquisitions: Default::default(),
            shard_id: AtomicU32::new(0),
            branch_writer: Arc::default(),
            routed_apply_lock: parking_lot::Mutex::new(()),
            membership: Default::default(),
            tenants: Default::default(),
            node: Default::default(),
            checkpoint_signal: OrderedMutex::new(has_recovered_pending),
            #[cfg(feature = "test-raw-store")]
            background_gate: Default::default(),
            checkpoint_wakeup: Condvar::new(),
            #[allow(clippy::disallowed_types)] // Paired with std::sync::Condvar + fail-closed checkpoint poison fence.
            checkpoint_sync: Mutex::new(CheckpointSync::default()),
            checkpoint_done: Condvar::new(),
            lane: Default::default(),
        });
        // A node's lanes share one fabric, which opens knowing none of them.
        if let Some(fabric) = runtime.pool().blob.fabric()
            && let Some(held) = runtime.closed()?
        {
            fabric.project_moves(&[(CLOSED_KEY.to_vec(), Some(held))])?;
        }
        runtime.index_receipts(false)?;
        super::files::install_files_approval(&runtime)?;
        // A read-only journal cannot checkpoint; its pending merges wait for recovery.
        if runtime.journal_writable() {
            runtime.settle_merges()?;
        }
        Ok(runtime)
    }

    /// False while the rows that refer into the journal are unproven.
    pub(crate) fn journal_writable(&self) -> bool {
        self.bound.shared.executor.writable()
    }

    /// Name the lane, which also makes it one a move has to be led in.
    pub fn set_shard_id(self: &Arc<Self>, shard_id: u32) {
        self.shard_id.store(shard_id, Ordering::Release);
        if let Some(fabric) = self.pool().blob.fabric() {
            let ledger: Arc<dyn MoveLedger> = self.clone();
            fabric.install_ledger(shard_id, Arc::downgrade(&ledger));
        }
    }

    pub fn shard_id(&self) -> u32 {
        self.shard_id.load(Ordering::Acquire)
    }

    pub(crate) fn join_node(&self, node: Vec<std::sync::Weak<Runtime>>) {
        let _ = self.node.set(node);
    }

    pub(crate) fn charge_by_tenant(&self, tenant: TenantOf) {
        // Remounting the policy keeps the first catalog, as the Store does.
        let _ = self.tenants.set(tenant);
    }

    pub fn on_membership(&self, hook: Arc<dyn Fn() -> Result<()> + Send + Sync>) -> Result<()> {
        self.membership
            .set(hook)
            .map_err(|_| Error::conflict("membership observer already installed"))
    }

    pub(super) fn membership_changed(&self) -> Result<()> {
        self.membership.get().map_or(Ok(()), |refresh| refresh())
    }

    pub fn set_shard_project_hook(&self, hook: ShardProjectHook) {
        *self.bound.shared.shard_router.write() = Some(hook);
        if self.bound.shared.executor.rebuild_routed_pages().is_err() {
            self.fail();
            model::log::error("gamja-pool", "could not recover routed page claims", &[]);
        }
    }

    pub(super) fn shard_project_hook(&self) -> Option<ShardProjectHook> {
        self.bound.shared.shard_router.read().clone()
    }

    /// Durably append and project one committed `GJS1` decision routed from Shard 0 onto this
    /// secondary shard's own embedded `BlockContainer` approval journal and `Store`.
    pub fn apply_routed_entry(&self, entry: RoutedShardEntry<'_>) -> Result<()> {
        let _guard = self.routed_apply_lock.lock();
        let decision = volume::journal::approval::Decision {
            order: 0,
            epoch: entry.epoch,
            term: entry.term,
            origin: Some((entry.origin_incarnation, entry.origin_sequence)),
            mutation: entry.mutation,
        };
        let executor = &self.bound.shared.executor;
        let known = || {
            executor.has_origin(ProjectionOrigin::for_mutation(
                entry.origin_incarnation,
                entry.origin_sequence,
                entry.term,
                entry.epoch,
                entry.mutation,
                entry.payload,
            )?)
        };
        // A secondary proof is written only after quorum. Finish a crash
        // between append and projection before allocating another order.
        let last = self.last_order();
        if self.projected_order() < last {
            self.project_through(last)?;
        }
        let retired = || executor.routed_through(&decision, entry.payload);
        if retired()? || known()? || retired()? {
            return Ok(());
        }
        let next_order = last
            .checked_add(1)
            .ok_or_else(|| Error::ResourceExhausted("Store approval order exhausted".into()))?;
        let record = ReplicatedRecord {
            order: next_order,
            epoch: entry.epoch,
            term: entry.term,
            origin_incarnation: entry.origin_incarnation,
            origin_sequence: entry.origin_sequence,
            mutation: entry.mutation,
            payload: entry.payload,
        };
        (self as &dyn replication::ApprovalApplyPort)
            .with_routed_room(|| executor.append_destination(&record))?;
        self.project_through(next_order)?;
        Ok(())
    }

    /// Initialize and register the table view's observer while replicated table KV applies
    /// are excluded, so a commit cannot be missed between the initial read and registration.
    pub fn install_table_kv_project_observer(
        &self,
        observer: TableKvProjectObserver,
        initialize: impl FnOnce(),
    ) {
        let mut slot = self.bound.shared.table_kv_observer.write();
        initialize();
        *slot = Some(observer);
    }

    pub(super) fn fence_poisoned(&self, message: &str) -> Error {
        self.fail();
        Error::outcome_unknown(message.to_owned())
    }

    pub fn last_order(&self) -> u64 {
        self.bound.shared.executor.last_order()
    }

    pub fn last_term(&self) -> u64 {
        self.bound.shared.executor.last_term()
    }

    pub fn visible_sequences(&self) -> [u64; 2] {
        self.bound.shared.executor.visible_sequences()
    }

    /// Durably append a pre-ordered Tier 1 replicated batch onto lane 0 as uncommitted log
    /// entries. Nothing becomes visible until [`Self::project_through`] learns the commit.
    pub fn append_replicated_batch(&self, records: &[ReplicatedRecord<'_>]) -> Result<usize> {
        (self as &dyn replication::ApprovalApplyPort)
            .with_append_room(|| self.bound.shared.executor.append_replicated(records))
    }

    /// Durably append an uncommitted leadership barrier created in `term`, returning its order.
    pub fn append_leadership_barrier(&self, term: u64) -> Result<u64> {
        let _permit = self.decision_permit()?;
        self.bound.shared.executor.append_control(term, None)
    }

    /// Highest replicated order projected into Block, Files, S3, manifest and table views.
    pub fn projected_order(&self) -> u64 {
        self.bound.shared.executor.projected_order()
    }

    /// Project every committed replicated entry through `order` into Block, Files, S3, and
    /// table KV views, returning the new projected order.
    pub fn project_through(&self, order: u64) -> Result<u64> {
        let shared = &self.bound.shared;
        let before = shared.executor.projected_order();
        let router = self.shard_project_hook();
        let projected = shared
            .executor
            .project_through(order, |payload, record, decision| {
                shared.project_with_router(self, payload, record, decision, router.as_ref())
            })?;
        let _ = self.lane.send(replication::lane::Event::Applied(projected));
        if projected > before {
            self.notify_checkpoint_progress();
            self.notify_checkpoint_if_needed();
            self.settle_merges()?;
        }
        Ok(projected)
    }

    /// Remove the uncommitted replicated suffix after `order`.
    pub fn truncate_replicated_after(&self, order: u64) -> Result<()> {
        self.bound.shared.executor.truncate_after(order)?;
        let _ = self.lane.send(replication::lane::Event::Truncated(order));
        Ok(())
    }

    /// Read held replicated log entries after `after_order`, resuming from `cursor` when valid.
    pub fn read_replicated_log(
        &self,
        after_order: u64,
        cursor: Option<LogReadCursor>,
        max_entries: impl Into<LogReadLimit>,
        max_payload_bytes: usize,
        with_payload: bool,
    ) -> Result<LogRead> {
        self.bound.shared.executor.read_log(
            after_order,
            cursor,
            max_entries,
            max_payload_bytes,
            with_payload,
        )
    }

    /// Creation term of the held replicated entry at `order`.
    pub fn replicated_term_at(&self, order: u64) -> Result<Option<u64>> {
        self.bound.shared.executor.term_at(order)
    }

    pub fn pool(&self) -> &Pool {
        &self.bound.pool
    }

    /// Internal diagnostic for the supervisor. Cleared only by reopening.
    pub fn journal_failure(&self) -> Option<&volume::journal::JournalFailure> {
        self.bound.shared.executor.journal_failure()
    }

    pub fn require_healthy(&self) -> Result<()> {
        if self.lane.snapshot().failed {
            return Err(Error::OutcomeUnknown(
                "approval runtime is fenced; reopen".into(),
            ));
        }
        self.bound
            .shared
            .executor
            .require_healthy()
            .inspect_err(|_| self.fail())
    }

    pub fn pending_status(&self) -> Result<PendingStatus> {
        self.bound.shared.executor.pending_status()
    }

    pub fn barrier_counts(&self) -> [volume::journal::BarrierCounts; 2] {
        self.bound.shared.executor.barrier_counts()
    }

    pub(crate) fn enter_barrier(
        &self,
        footprint: Footprint,
        charge: Charge,
    ) -> Result<BarrierGuard<'_, Footprint, Job, SLOTS>> {
        self.bound.shared.executor.enter_barrier(footprint, charge)
    }

    pub fn filesystem(&self, dataset: DatasetId, create: bool) -> Result<Arc<Files>> {
        self.require_healthy()?;
        self.bound.pool.filesystem(dataset, create)
    }

    pub fn block_owner(self: &Arc<Self>, shard: ShardId) -> Block {
        Block::new(
            self.clone(),
            Arc::new(
                pool_block::NativeBlockShard::new(
                    self.bound.pool.store.clone(),
                    shard,
                    self.bound.pool.blob.slab().clone(),
                )
                .with_writer(self.branch_writer.clone()),
            ),
        )
    }

    pub fn close_admission(&self) -> Result<()> {
        let result = self.bound.shared.executor.close_admission();
        self.notify_checkpoint();
        result
    }

    pub fn is_closed_and_idle(&self) -> Result<bool> {
        self.bound.shared.executor.is_closed_and_idle()
    }

    /// The server closes ingress and joins the worker set before calling drain.
    /// Keeps the drained `Pool` and journal segments open for offline maintenance.
    pub fn drain_into_maintenance(mut self, timeout: Duration) -> Result<DrainedShared> {
        if let Some(coord) = self.quorum() {
            coord.shutdown();
        }
        self.bound.shared.executor.require_healthy()?;
        if !self.is_closed_and_idle()? {
            return Err(Error::Conflict(
                "approval workers must settle before draining".into(),
            ));
        }
        let batch = self.checkpoint_batch_limit();
        while self.checkpoint(batch)? != 0 {}
        let generation = self.bound.shared.executor.drain(timeout)?;
        Ok(DrainedShared {
            bound: self.bound,
            generation,
        })
    }

    /// The server closes ingress and joins the worker set before calling drain.
    pub fn drain(self, timeout: Duration) -> Result<u64> {
        Ok(self.drain_into_maintenance(timeout)?.generation())
    }
}
