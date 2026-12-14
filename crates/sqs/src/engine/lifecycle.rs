//! Queue runtime installation and generation-scoped deletion.
//! Local gates coordinate resident handles. The catalog storage identity
//! isolates peer cleanup in both the durable cell and route keyspaces.
use super::{MAX_RESIDENT_QUEUES, SqsEngine};
use crate::{
    catalog::{QueueRecord, SqsCatalog},
    cell::{
        QueueRuntime,
        store::{CellDurableStore, queue_hash},
    },
};
use contracts::sqs::{SqsError, SqsResult};
use parking_lot::Mutex;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

// Serialize only local route pin/unpin operations. Activation and retirement
// are ordered exclusively by durable cell predicates outside these locks.
fn route_gate(hash: &[u8; 8]) -> &'static Mutex<()> {
    static GATES: [Mutex<()>; 256] = [const { Mutex::new(()) }; 256];
    &GATES[usize::from(hash[0])]
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum QueueLifecycle {
    Active,
    Deleting(u64),
}

/// Per-queue lifecycle gate: `delete_serial` serializes concurrent deletes while `state` is held
/// only for the brief tombstone/detach transition so concurrent callers fail closed immediately
/// instead of blocking behind `QueueRuntime::drain_writers`.
pub(crate) struct QueueLifecycleGate {
    delete_serial: Mutex<()>,
    completed: AtomicU64,
    pub(crate) state: parking_lot::RwLock<QueueLifecycle>,
}

impl QueueLifecycleGate {
    fn new_active() -> Self {
        Self {
            delete_serial: Mutex::new(()),
            completed: AtomicU64::new(0),
            state: parking_lot::RwLock::new(QueueLifecycle::Active),
        }
    }

    fn complete_delete(&self, state: &mut QueueLifecycle, generation: u64) {
        if *state == QueueLifecycle::Deleting(generation) {
            self.completed.fetch_add(1, Ordering::Relaxed);
            *state = QueueLifecycle::Active;
        }
    }
}

/// A caller pins the gate before waiting on either lock. Only the registry
/// and these leases own strong references.
pub(super) struct QueueLifecycleLease<'a> {
    engine: &'a SqsEngine,
    pk: &'a str,
    gate: Option<Arc<QueueLifecycleGate>>,
    completed_at_entry: u64,
}

impl std::ops::Deref for QueueLifecycleLease<'_> {
    type Target = QueueLifecycleGate;

    fn deref(&self) -> &Self::Target {
        let Some(gate) = self.gate.as_deref() else {
            unreachable!("only Drop takes the gate from a lease")
        };
        gate
    }
}

impl QueueLifecycleLease<'_> {
    fn lock_delete(&self, replay: Option<u64>) -> SqsResult<parking_lot::MutexGuard<'_, ()>> {
        let guard = self.delete_serial.lock();
        // URL deletes lack a generation. A waiter that predates completion
        // must never resolve its reusable URL against a replacement queue.
        if replay.is_none() && self.completed.load(Ordering::Relaxed) != self.completed_at_entry {
            return Err(SqsError::non_existent_queue());
        }
        Ok(guard)
    }
}

impl Drop for QueueLifecycleLease<'_> {
    fn drop(&mut self) {
        let mut locks = self.engine.queue_locks.lock();
        // Drop our reference under the registry lock so simultaneous releases
        // cannot both see another caller and leave an idle gate behind.
        drop(self.gate.take());
        if locks
            .get(self.pk)
            .is_some_and(|gate| Arc::strong_count(gate) == 1)
        {
            locks.remove(self.pk);
        }
    }
}

impl SqsEngine {
    pub(super) fn queue_lifecycle_lock<'a>(&'a self, pk: &'a str) -> QueueLifecycleLease<'a> {
        let mut locks = self.queue_locks.lock();
        let gate = locks
            .entry(pk.to_owned())
            .or_insert_with(|| Arc::new(QueueLifecycleGate::new_active()));
        QueueLifecycleLease {
            engine: self,
            pk,
            gate: Some(Arc::clone(gate)),
            completed_at_entry: gate.completed.load(Ordering::Relaxed),
        }
    }

    pub(crate) fn with_active_queue_lifecycle<T>(
        &self,
        pk: &str,
        f: impl FnOnce() -> SqsResult<T>,
    ) -> SqsResult<T> {
        let lifecycle = self.queue_lifecycle_lock(pk);
        let lc_guard = lifecycle.state.read();
        if matches!(*lc_guard, QueueLifecycle::Deleting(_)) {
            return Err(SqsError::non_existent_queue());
        }
        f()
    }

    /// Resolve the durable cell and routing identity for an active queue.
    pub fn queue_storage_key(&self, pk: &str) -> SqsResult<String> {
        Ok(self.catalog.get_queue_by_pk(pk)?.storage_key)
    }

    fn resident_runtime(&self, queue: &QueueRecord) -> Option<Arc<QueueRuntime>> {
        self.runtimes
            .lock()
            .get(&queue.pk)
            .filter(|rt| rt.generation == queue.generation && !rt.is_fenced())
            .cloned()
    }

    fn lock_for_install<'a>(
        &self,
        active: &QueueRecord,
        lifecycle: &'a QueueLifecycleGate,
    ) -> SqsResult<parking_lot::RwLockWriteGuard<'a, QueueLifecycle>> {
        let mut lc_guard = lifecycle.state.write();
        // Never infer age from unequal random generations. Revalidate
        // under the per-key installation lock before touching a resident.
        if self.catalog.get_queue_by_pk(&active.pk)?.generation != active.generation {
            return Err(SqsError::non_existent_queue());
        }
        if let QueueLifecycle::Deleting(owner) = *lc_guard {
            if owner == active.generation {
                return Err(SqsError::non_existent_queue());
            }
            // A peer completed the old deletion. Its gate cannot fence this generation.
            *lc_guard = QueueLifecycle::Active;
        }
        Ok(lc_guard)
    }

    pub(crate) fn get_or_open_runtime(&self, queue: &QueueRecord) -> SqsResult<Arc<QueueRuntime>> {
        if let Some(rt) = self.resident_runtime(queue) {
            return Ok(rt);
        }
        // The caller's initial resolution can race a peer deletion. Do
        // this cold-path probe outside the installation critical section.
        let active = self.catalog.get_queue_by_pk(&queue.pk)?;
        if active.generation != queue.generation || active.storage_key != queue.storage_key {
            return Err(SqsError::non_existent_queue());
        }
        let lifecycle = self.queue_lifecycle_lock(&queue.pk);
        let lc_guard = self.lock_for_install(&active, &lifecycle)?;
        if let Some(rt) = self.resident_runtime(&active) {
            return Ok(rt);
        }
        let qhash = queue_hash(&active.storage_key);
        let durable = {
            let _route = route_gate(&qhash).lock();
            if self.catalog.get_queue_by_pk(&active.pk)?.generation != active.generation {
                return Err(SqsError::non_existent_queue());
            }
            let (store, durability) = self
                .store_router
                .open_queue_handles(active.storage_key.as_bytes())
                .map_err(SqsError::from_model_error)?;
            CellDurableStore::with_durability(store, Arc::clone(&self.slab), durability)
        };
        drop(lc_guard);
        let validate = || {
            let current = self.catalog.get_queue_by_pk(&active.pk)?;
            if current.generation != active.generation || current.storage_key != active.storage_key
            {
                return Err(SqsError::non_existent_queue());
            }
            Ok(())
        };
        // A different queue on this stripe can retire during activation.
        let mut live = None;
        for _ in 0..8 {
            live = durable.try_open_generation(qhash, validate)?;
            if live.is_some() {
                break;
            }
        }
        let live = live.ok_or_else(|| SqsError::internal("SQS activation contention"))?;

        // Another opener may have installed the runtime, or deletion may have
        // retired this generation while the conditional activation was in flight.
        let lc_guard = self.lock_for_install(&active, &lifecycle)?;
        if let Some(rt) = self.resident_runtime(&active) {
            return Ok(rt);
        }
        let rt = Arc::new(QueueRuntime::recover(
            &active,
            durable,
            live,
            Arc::clone(&self.wheel),
            Arc::clone(&self.wheel_wake),
            Arc::clone(&self.clock),
            crate::cell::DEFAULT_MAX_RESIDENT_PER_CELL,
        )?);
        // A peer can tombstone during runtime recovery. Only cleanup may
        // unpin, since it can still need this route to find durable cells.
        let current = self
            .catalog
            .get_queue_by_pk(&active.pk)
            .inspect_err(|_| rt.cancel_all_timers())?;
        if current.generation != active.generation {
            rt.cancel_all_timers();
            return Err(SqsError::non_existent_queue());
        }
        let mut evicted: Vec<Arc<QueueRuntime>> = Vec::new();
        {
            let mut guard = self.runtimes.lock();
            if guard.len() >= MAX_RESIDENT_QUEUES && !guard.contains_key(&active.pk) {
                let idle_keys: Vec<String> = guard
                    .iter()
                    .filter(|(_, r)| r.approximate_counts().1 == 0 && Arc::strong_count(r) == 1)
                    .take((guard.len() + 1).saturating_sub(MAX_RESIDENT_QUEUES))
                    .map(|(k, _)| k.clone())
                    .collect();
                for k in idle_keys {
                    if let Some(old) = guard.remove(&k) {
                        evicted.push(old);
                    }
                }
            }
            if let Some(old) = guard.insert(active.pk.clone(), Arc::clone(&rt)) {
                old.mark_fenced();
                evicted.push(old);
            }
        }
        drop(lc_guard);
        for old in evicted {
            old.cancel_all_timers();
        }
        Ok(rt)
    }

    /// Delete a queue with a durable `deleting` tombstone + runtime write fence before releasing
    /// the route pin and removing the catalog entry. Safe to retry if purge or unpin fails.
    pub(crate) fn delete_queue_fenced(&self, queue_url: &str) -> SqsResult<()> {
        let (ns, name) = contracts::sqs::parse_queue_url_parts(queue_url, "root")?;
        let pk = SqsCatalog::queue_pk(&ns, &name);
        self.delete_under_gate(&pk, None, || {
            self.catalog
                .mark_queue_deleting_by_url(queue_url, "root")
                .map(Some)
        })
    }

    /// Continue only the committed tombstone. A late replay must never
    /// initiate another delete using a reusable URL.
    pub fn finish_queue_delete(&self, pk: &str, generation: u64, revision: u64) -> SqsResult<()> {
        self.delete_under_gate(pk, Some(generation), || {
            let Some(row) = self.catalog.get_queue_by_pk_uncached_raw(pk)? else {
                return Ok(None);
            };
            if row.generation != generation {
                return Ok(None);
            }
            if !row.deleting || row.revision != revision {
                return Err(SqsError::internal("queue tombstone mismatch"));
            }
            Ok(Some(row))
        })
    }

    fn delete_under_gate(
        &self,
        pk: &str,
        replay: Option<u64>,
        tombstone: impl FnOnce() -> SqsResult<Option<QueueRecord>>,
    ) -> SqsResult<()> {
        let lifecycle = self.queue_lifecycle_lock(pk);
        let _del_guard = lifecycle.lock_delete(replay)?;

        // 1. Persist durable `deleting = true` tombstone and detach/fence any resident runtime
        //    under `state.write()`, then release `state.write()` before waiting for in-flight
        //    writers to drain so concurrent callers immediately observe `Deleting` and fail closed.
        let (queue, resident) = {
            let mut lc_guard = lifecycle.state.write();
            let Some(queue) = tombstone()? else {
                if let Some(generation) = replay {
                    lifecycle.complete_delete(&mut lc_guard, generation);
                }
                return Ok(());
            };
            *lc_guard = QueueLifecycle::Deleting(queue.generation);
            let mut runtimes = self.runtimes.lock();
            let resident = if runtimes
                .get(pk)
                .is_some_and(|rt| rt.generation == queue.generation)
            {
                runtimes.remove(pk)
            } else {
                None
            };
            if let Some(ref rt) = resident {
                rt.mark_fenced();
            }
            (queue, resident)
        };

        // 2. Drain local writers outside the lifecycle state and route locks. Revoke
        // the shared capability before taking the first purge snapshot, including
        // on a cold replay where this engine has never hosted the queue.
        if let Some(rt) = &resident {
            rt.drain_writers();
        }
        let qhash = queue_hash(&queue.storage_key);
        let durable = {
            let _route = route_gate(&qhash).lock();
            if let Some(rt) = &resident {
                rt.durable.clone()
            } else {
                let (store, durability) = self
                    .store_router
                    .open_queue_handles(queue.storage_key.as_bytes())
                    .map_err(SqsError::from_model_error)?;
                CellDurableStore::with_durability(store, Arc::clone(&self.slab), durability)
            }
        };
        durable.retire_generation(&qhash)?;
        durable.purge_queue_records(&qhash)?;

        // 3. Release the durable route pin ONLY after every writer is fenced/drained and purged.
        {
            let _route = route_gate(&qhash).lock();
            self.store_router
                .unpin_queue(queue.storage_key.as_bytes())
                .map_err(SqsError::from_model_error)?;
        }

        // 4. Remove the durable catalog tombstone last so retries remain possible on error.
        self.catalog.delete_queue_tombstone(&queue)?;

        // Allow recreation on this same gate even if old callers are still waiting.
        lifecycle.complete_delete(&mut lifecycle.state.write(), queue.generation);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SqsConfig;
    use bytes::Bytes;
    use contracts::{
        slab::{CompactReport, ExtentPtr, SlabPort},
        sqs::{CreateQueueReq, SqsPort},
    };
    use model::{Result, cdc::Sketch};
    use std::io::Read;
    use table::engine::TableEngine;
    use volume::{Limits, Store, device::Group};

    // Empty queue operations must never touch slab storage.
    struct InlineSlab;
    impl SlabPort for InlineSlab {
        fn put(&self, _: &[u8]) -> Result<ExtentPtr> {
            unreachable!()
        }
        fn put_batch(&self, _: &[(&[u8], Sketch)]) -> Result<Vec<ExtentPtr>> {
            unreachable!()
        }
        fn put_stream(&self, _: &mut dyn Read) -> Result<Vec<ExtentPtr>> {
            unreachable!()
        }
        fn put_aligned(&self, _: &[u8], _: usize) -> Result<Vec<ExtentPtr>> {
            unreachable!()
        }
        fn pin(&self, _: &ExtentPtr) -> Result<ExtentPtr> {
            unreachable!()
        }
        fn get(&self, _: &ExtentPtr) -> Result<Bytes> {
            unreachable!()
        }
        fn get_batch(&self, _: &[ExtentPtr]) -> Result<Vec<Bytes>> {
            unreachable!()
        }
        fn release(&self, _: &ExtentPtr) -> Result<()> {
            unreachable!()
        }
        fn compact(&self) -> Result<CompactReport> {
            unreachable!()
        }
    }

    fn fixture() -> (tempfile::TempDir, Arc<SqsEngine>) {
        let dir = tempfile::tempdir().unwrap();
        let group = Group::create_image(dir.path().join("lifecycle.img"), 32 << 20).unwrap();
        let store = Arc::new(Store::new(group, Limits::default()).unwrap());
        let slab: Arc<dyn SlabPort> = Arc::new(InlineSlab);
        let tables = Arc::new(TableEngine::new(
            store.clone(),
            slab.clone(),
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        ));
        (
            dir,
            SqsEngine::open(store, slab, tables.clone(), tables, SqsConfig::default()),
        )
    }

    #[test]
    fn absent_delete_replay_reclaims_every_gate() {
        let (_dir, engine) = fixture();
        const N: usize = 128;
        for count in [N, 2 * N] {
            for i in 0..count {
                let pk = SqsCatalog::queue_pk("root", &format!("gone-{count}-{i}"));
                engine.finish_queue_delete(&pk, 1, 2).unwrap();
                engine.finish_queue_delete(&pk, 1, 2).unwrap();
            }
            assert_eq!(engine.queue_locks.lock().len(), 0);
            assert!(engine.runtimes.lock().is_empty());
        }
    }

    #[test]
    fn waiter_keeps_same_gate_through_delete_and_recreation() {
        let (_dir, engine) = fixture();
        let req = CreateQueueReq {
            namespace: "root".into(),
            queue_name: "recreated".into(),
            ..Default::default()
        };
        let (created, _) = engine.catalog.create_queue(&req).unwrap();
        let old = engine
            .catalog
            .mark_queue_deleting_by_url(&created.queue_url, "root")
            .unwrap();
        let pk = old.pk.as_str();
        assert!(
            engine
                .finish_queue_delete(pk, old.generation, old.revision + 1)
                .is_err()
        );
        assert!(engine.queue_locks.lock().is_empty());

        std::thread::scope(|scope| {
            engine
                .delete_under_gate(pk, Some(old.generation), || {
                    let (ready, waiting) = std::sync::mpsc::channel();
                    let engine = &engine;
                    let req = &req;
                    let generation = old.generation;
                    scope.spawn(move || {
                        let waiter = engine.queue_lifecycle_lock(pk);
                        assert!(waiter.delete_serial.try_lock().is_none());
                        ready.send(()).unwrap();
                        let serial = waiter.lock_delete(Some(generation)).unwrap();
                        let newcomer = engine.queue_lifecycle_lock(pk);
                        assert!(std::ptr::eq(&*waiter, &*newcomer));
                        let runtime = tokio::runtime::Builder::new_current_thread()
                            .build()
                            .unwrap();
                        runtime.block_on(engine.create_queue(req)).unwrap();
                        drop(serial);
                        assert!(waiter.lock_delete(None).is_err());
                        assert!(newcomer.lock_delete(None).is_ok());
                    });
                    waiting.recv().unwrap();
                    Ok(Some(old.clone()))
                })
                .unwrap();
        });
        assert!(engine.queue_locks.lock().is_empty());
        let current = engine.catalog.get_queue_by_pk(pk).unwrap();
        assert_ne!(current.generation, old.generation);
        engine
            .finish_queue_delete(pk, old.generation, old.revision)
            .unwrap();
        assert_eq!(
            engine.catalog.get_queue_by_pk(pk).unwrap().generation,
            current.generation
        );
        assert!(engine.queue_locks.lock().is_empty());
    }
}
