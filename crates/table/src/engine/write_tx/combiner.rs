//! Flat-combining group-commit coordinator (`TableWriteCoordinator`) for sharded table writes.
//!
//! Replaces raw per-shard `Mutex<()>` serialization with a two-mode shard coordinator:
//! - **Exclusive mode** (`lock_shard` / `lock_shards`): serializes DDL, `BatchWrite`,
//!   `TransactWrite`, split fencing, and branch writes using sorted, deduplicated shard order.
//! - **Combinable OLTP mode** (`execute_combinable`): uncontended callers execute inline as
//!   shard leader with zero boxing or condvar overhead; contended callers enqueue into a
//!   bounded per-shard queue (`MAX_COMBINED_BATCH = 64`), and the active leader coalesces
//!   same-table ops into one `TableWriteTx` + one `commit_write_tx_locked` using
//!   `TableWriteTx::with_savepoint` for per-item ACID isolation.

use super::{TableWriteTx, exec::PendingSlabRelease};
use crate::engine::{
    TableEngine, WriteContext,
    registry::{WRITE_LOCK_SHARDS, write_lock_shard_index},
};
use contracts::table::{Item, TableId};
use model::{
    CachePadded, Error, Result,
    completion::{BatchCompletionGuard, CompletionSlot},
};
use parking_lot::{Condvar, Mutex};
use std::{collections::VecDeque, sync::Arc};

/// Maximum number of queued combinable operations coalesced into a single leader batch.
pub(crate) const MAX_COMBINED_BATCH: usize = 64;

pub(crate) type QueuedWriteTask =
    Box<dyn FnOnce(&TableEngine, &mut TableWriteTx) -> Result<Option<Item>> + Send>;

struct PendingCombinableOp {
    submitter: Arc<TableEngine>,
    table_id: TableId,
    ctx: WriteContext,
    task: QueuedWriteTask,
    slot: Arc<CompletionSlot<Option<Item>>>,
}

struct ShardState {
    leader_active: bool,
    exclusive: bool,
    exclusive_waiters: usize,
    queue: VecDeque<PendingCombinableOp>,
}

/// Per-shard flat-combining + exclusive-barrier coordinator.
pub(crate) struct ShardCombiner {
    state: Mutex<ShardState>,
    queue_cv: Condvar,
    exclusive_cv: Condvar,
    space_cv: Condvar,
}

impl Default for ShardCombiner {
    fn default() -> Self {
        Self::new()
    }
}

impl ShardCombiner {
    pub(crate) fn new() -> Self {
        Self {
            state: Mutex::new(ShardState {
                leader_active: false,
                exclusive: false,
                exclusive_waiters: 0,
                queue: VecDeque::new(),
            }),
            queue_cv: Condvar::new(),
            exclusive_cv: Condvar::new(),
            space_cv: Condvar::new(),
        }
    }

    /// Acquires exclusive access to this shard, waiting until any active leader finishes.
    pub(crate) fn lock_exclusive(&self) -> ShardExclusiveGuard<'_> {
        let mut state = self.state.lock();
        state.exclusive_waiters += 1;
        while state.leader_active || state.exclusive {
            self.exclusive_cv.wait(&mut state);
        }
        state.exclusive_waiters -= 1;
        state.exclusive = true;
        ShardExclusiveGuard { shard: self }
    }
}

/// RAII exclusive lock guard on a single [`ShardCombiner`].
pub(crate) struct ShardExclusiveGuard<'a> {
    shard: &'a ShardCombiner,
}

impl Drop for ShardExclusiveGuard<'_> {
    fn drop(&mut self) {
        let mut state = self.shard.state.lock();
        state.exclusive = false;
        if state.exclusive_waiters > 0 {
            self.shard.exclusive_cv.notify_one();
        } else {
            self.shard.queue_cv.notify_all();
            self.shard.space_cv.notify_all();
        }
    }
}

/// RAII leader guard ensuring `leader_active` is always cleared and waiters/exclusive callers
/// are woken even if the leader unwinds due to a panic.
struct LeaderGuard<'a> {
    shard: &'a ShardCombiner,
}

impl Drop for LeaderGuard<'_> {
    fn drop(&mut self) {
        let mut state = self.shard.state.lock();
        state.leader_active = false;
        // Always wake `queue_cv` so waiters whose completion slots were already populated can
        // return immediately even while an exclusive waiter is pending; `exclusive_waiters > 0`
        // prevents unfinished waiters from stealing leadership ahead of the exclusive writer.
        self.shard.queue_cv.notify_all();
        if state.exclusive_waiters > 0 {
            self.shard.exclusive_cv.notify_one();
        } else {
            self.shard.space_cv.notify_all();
        }
    }
}

fn pop_same_table_batch(queue: &mut VecDeque<PendingCombinableOp>) -> Vec<PendingCombinableOp> {
    let Some(first) = queue.front() else {
        return Vec::new();
    };
    // Clones share a store and durability bridge through the coordinator, but
    // with_slab_port can change the allocator owned by a transaction. Never
    // let a later compatible write overtake an incompatible one on this table.
    let target_tid = first.table_id;
    let slab = Arc::clone(first.submitter.slab_port());
    let mut batch = Vec::with_capacity(queue.len().min(MAX_COMBINED_BATCH));
    let mut remaining = VecDeque::with_capacity(queue.len());
    while let Some(op) = queue.pop_front() {
        if op.table_id == target_tid && batch.len() < MAX_COMBINED_BATCH {
            if !Arc::ptr_eq(&slab, op.submitter.slab_port()) {
                remaining.push_back(op);
                remaining.append(queue);
                break;
            }
            batch.push(op);
        } else {
            remaining.push_back(op);
        }
    }
    *queue = remaining;
    batch
}

fn execute_combined_batch(batch: Vec<PendingCombinableOp>) -> Option<PendingSlabRelease> {
    let first = batch.first()?;
    let engine = Arc::clone(&first.submitter);
    let target_tid = first.table_id;
    let is_platform = engine
        .get_table_schema(target_tid)
        .is_ok_and(|s| s.is_platform_managed());
    if is_platform {
        model::io::with_class(model::io::Class::Control, || {
            execute_combined_batch_inner(&engine, target_tid, batch)
        })
    } else {
        execute_combined_batch_inner(&engine, target_tid, batch)
    }
}

fn execute_combined_batch_inner(
    engine: &TableEngine,
    target_tid: TableId,
    batch: Vec<PendingCombinableOp>,
) -> Option<PendingSlabRelease> {
    let mut slot_guard = BatchCompletionGuard::new(
        batch.iter().map(|op| Arc::clone(&op.slot)),
        "table group combiner leader panicked",
    );

    let mut wtx = match engine.begin_write_tx() {
        Ok(tx) => tx,
        Err(err) => {
            for op in batch {
                op.slot.set_once(Err(err.duplicate()));
            }
            slot_guard.disarm();
            return None;
        }
    };

    let mut results = Vec::with_capacity(batch.len());
    let mut commit_ctx: Option<WriteContext> = None;

    for op in batch {
        let PendingCombinableOp {
            submitter,
            ctx,
            task,
            slot,
            ..
        } = op;
        let op_res = wtx.with_savepoint(|tx| task(&submitter, tx));
        if op_res.is_ok() && commit_ctx.is_none() {
            commit_ctx = Some(ctx);
        }
        results.push((slot, op_res));
    }

    let (pending, commit_err) = match commit_ctx {
        Some(ctx) => match engine.commit_write_tx_locked_deferred(target_tid, &ctx, wtx) {
            Ok(pending) => (Some(pending), None),
            Err(err) => (None, Some(err)),
        },
        None => (None, None),
    };

    for (slot, op_res) in results {
        let final_res = match (&op_res, &commit_err) {
            (Ok(_), Some(err)) => Err(err.duplicate()),
            _ => op_res,
        };
        slot.set_once(final_res);
    }
    slot_guard.disarm();
    pending
}

/// 64-shard write coordinator combining concurrent single-table OLTP operations while
/// preserving deadlock-free multi-shard exclusive locking for DDL and multi-item transactions.
pub(crate) struct TableWriteCoordinator {
    shards: [CachePadded<ShardCombiner>; WRITE_LOCK_SHARDS],
}

impl TableWriteCoordinator {
    pub(crate) fn new() -> Self {
        Self {
            shards: std::array::from_fn(|_| CachePadded::new(ShardCombiner::new())),
        }
    }

    pub(crate) fn lock_shard(&self, table_id: TableId) -> ShardExclusiveGuard<'_> {
        self.shards[write_lock_shard_index(table_id)].lock_exclusive()
    }

    pub(crate) fn lock_shards(&self, table_ids: &[TableId]) -> Vec<ShardExclusiveGuard<'_>> {
        let mut indices: Vec<usize> = table_ids
            .iter()
            .map(|&tid| write_lock_shard_index(tid))
            .collect();
        indices.sort_unstable();
        indices.dedup();
        indices
            .into_iter()
            .map(|idx| self.shards[idx].lock_exclusive())
            .collect()
    }

    pub(crate) fn execute_combinable(
        &self,
        engine: &TableEngine,
        table_id: TableId,
        ctx: &WriteContext,
        inline: impl FnOnce(&mut TableWriteTx) -> Result<Option<Item>>,
        into_queued: impl FnOnce() -> QueuedWriteTask,
    ) -> Result<Option<Item>> {
        let shard = &self.shards[write_lock_shard_index(table_id)];
        let mut state = shard.state.lock();

        if !state.exclusive
            && state.exclusive_waiters == 0
            && !state.leader_active
            && state.queue.is_empty()
        {
            state.leader_active = true;
            drop(state);

            // One transaction per turn, even if producers continuously refill the queue.
            let leader_guard = LeaderGuard { shard };
            let result = engine.run_write_tx_locked_deferred(table_id, ctx, inline);
            drop(leader_guard);
            let (value, pending) = result?;
            pending.flush();
            return Ok(value);
        }

        drop(state);
        let submitter = Arc::new(engine.clone());
        let task = into_queued();
        let mut state = shard.state.lock();
        while state.queue.len() >= MAX_COMBINED_BATCH {
            shard.space_cv.wait(&mut state);
        }

        let slot = Arc::new(CompletionSlot::new());
        state.queue.push_back(PendingCombinableOp {
            submitter,
            table_id,
            ctx: ctx.clone(),
            task,
            slot: Arc::clone(&slot),
        });

        loop {
            if let Some(res) = slot.try_take() {
                return res;
            }
            // Only the oldest queued submitter leads. Its slot is necessarily in
            // this batch, so it never has to drain other tables to reach its own op.
            if !state.leader_active
                && !state.exclusive
                && state.exclusive_waiters == 0
                && state
                    .queue
                    .front()
                    .is_some_and(|op| Arc::ptr_eq(&op.slot, &slot))
            {
                state.leader_active = true;
                let batch = pop_same_table_batch(&mut state.queue);
                shard.space_cv.notify_all();
                drop(state);

                let leader_guard = LeaderGuard { shard };
                let pending = execute_combined_batch(batch);
                drop(leader_guard);
                if let Some(pending) = pending {
                    pending.flush();
                }
                return slot.try_take().ok_or_else(|| {
                    Error::outcome_unknown("table combiner did not complete the leading operation")
                })?;
            }
            shard.queue_cv.wait(&mut state);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::WriteOpKind;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::sync::Barrier;
    use volume::{Store, device::Group};

    #[test]
    fn queued_batch_panic_completes_waiter_and_allows_next_leader() {
        let dir = tempfile::tempdir().unwrap();
        let group = Group::create_image(dir.path().join("t.img"), 64 * 1024 * 1024).unwrap();
        let store = Arc::new(Store::new(group, Default::default()).unwrap());
        let slab = Arc::new(
            replication::slab::SlabFabric::open_embedded_container(
                store.block_container(),
                Some(Arc::clone(&store)),
            )
            .unwrap(),
        );
        let engine = TableEngine::new(store, slab);
        let coord = TableWriteCoordinator::new();
        let tid = TableId(42);
        let ctx = WriteContext {
            table_id: tid,
            kind: WriteOpKind::PutItem,
        };
        let shard = &coord.shards[write_lock_shard_index(tid)];
        let entered = Barrier::new(2);
        let release = Barrier::new(2);

        let (lead_res, first_queued_res, waiter_res) = std::thread::scope(|s| {
            let lead = s.spawn(|| {
                coord.execute_combinable(
                    &engine,
                    tid,
                    &ctx,
                    |_| {
                        entered.wait();
                        release.wait();
                        Ok(None)
                    },
                    || unreachable!(),
                )
            });
            entered.wait();

            let first = s.spawn(|| {
                catch_unwind(AssertUnwindSafe(|| {
                    coord.execute_combinable(
                        &engine,
                        tid,
                        &ctx,
                        |_| unreachable!(),
                        || Box::new(|_, _| Ok(None)),
                    )
                }))
            });
            while shard.state.lock().queue.is_empty() {
                std::thread::yield_now();
            }

            let waiter = s.spawn(|| {
                coord.execute_combinable(
                    &engine,
                    tid,
                    &ctx,
                    |_| unreachable!(),
                    || Box::new(|_, _| panic!("simulated queued write panic")),
                )
            });
            while shard.state.lock().queue.len() < 2 {
                std::thread::yield_now();
            }

            release.wait();
            (
                lead.join().unwrap(),
                first.join().unwrap(),
                waiter.join().unwrap(),
            )
        });

        assert!(lead_res.unwrap().is_none());
        assert!(first_queued_res.is_err());
        match waiter_res {
            Err(Error::OutcomeUnknown(msg)) => {
                assert_eq!(msg.as_ref(), "table group combiner leader panicked");
            }
            other => panic!("expected OutcomeUnknown, got {other:?}"),
        }

        let next = coord.execute_combinable(&engine, tid, &ctx, |_| Ok(None), || unreachable!());
        assert!(next.unwrap().is_none());
    }
}
