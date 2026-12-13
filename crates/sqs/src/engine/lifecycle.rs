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
use parking_lot::{Condvar, Mutex};
use std::{collections::BTreeMap, sync::Arc};

// Cold open takes lifecycle state then the route stripe for validation and pinning.
// An activation may block on quorum. Track only outstanding opens per generation
// so retirement can drain them without holding either lock over the write.
struct RouteGate {
    opening: Mutex<BTreeMap<[u8; 8], usize>>,
    drained: Condvar,
}

fn route_gate(hash: &[u8; 8]) -> &'static RouteGate {
    static GATES: [RouteGate; 256] = [const {
        RouteGate {
            opening: Mutex::new(BTreeMap::new()),
            drained: Condvar::new(),
        }
    }; 256];
    &GATES[usize::from(hash[0])]
}

struct Activation([u8; 8]);

impl Drop for Activation {
    fn drop(&mut self) {
        let gate = route_gate(&self.0);
        let mut opening = gate.opening.lock();
        if let Some(count) = opening.get_mut(&self.0) {
            *count -= 1;
            if *count == 0 {
                opening.remove(&self.0);
                gate.drained.notify_all();
            }
        }
    }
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
    pub(crate) state: parking_lot::RwLock<QueueLifecycle>,
}

impl QueueLifecycleGate {
    fn new_active() -> Self {
        Self {
            delete_serial: Mutex::new(()),
            state: parking_lot::RwLock::new(QueueLifecycle::Active),
        }
    }
}

impl SqsEngine {
    pub(crate) fn queue_lifecycle_lock(&self, pk: &str) -> Arc<QueueLifecycleGate> {
        let mut locks = self.queue_locks.lock();
        Arc::clone(
            locks
                .entry(pk.to_owned())
                .or_insert_with(|| Arc::new(QueueLifecycleGate::new_active())),
        )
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
        lifecycle: &'a Arc<QueueLifecycleGate>,
    ) -> SqsResult<parking_lot::RwLockWriteGuard<'a, QueueLifecycle>> {
        let mut lc_guard = lifecycle.state.write();
        if !self
            .queue_locks
            .lock()
            .get(&active.pk)
            .is_some_and(|cur| Arc::ptr_eq(cur, lifecycle))
        {
            return Err(SqsError::non_existent_queue());
        }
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
        let (durable, activation) = {
            let mut opening = route_gate(&qhash).opening.lock();
            if self.catalog.get_queue_by_pk(&active.pk)?.generation != active.generation {
                return Err(SqsError::non_existent_queue());
            }
            let (store, durability) = self
                .store_router
                .open_queue_handles(active.storage_key.as_bytes())
                .map_err(SqsError::from_model_error)?;
            let durable =
                CellDurableStore::with_durability(store, Arc::clone(&self.slab), durability);
            *opening.entry(qhash).or_default() += 1;
            (durable, Activation(qhash))
        };
        drop(lc_guard);
        let live = durable.open_generation(qhash)?;
        drop(activation);

        // Another opener may have installed the runtime, or deletion may have
        // detached this lifecycle while the conditional activation was in flight.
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
        let _del_guard = lifecycle.delete_serial.lock();

        // 1. Persist durable `deleting = true` tombstone and detach/fence any resident runtime
        //    under `state.write()`, then release `state.write()` before waiting for in-flight
        //    writers to drain so concurrent callers immediately observe `Deleting` and fail closed.
        let (queue, resident) = {
            let mut lc_guard = lifecycle.state.write();
            if !self
                .queue_locks
                .lock()
                .get(pk)
                .is_some_and(|cur| Arc::ptr_eq(cur, &lifecycle))
            {
                return Err(SqsError::non_existent_queue());
            }
            let Some(queue) = tombstone()? else {
                if let QueueLifecycle::Deleting(owner) = *lc_guard
                    && replay == Some(owner)
                {
                    self.queue_locks.lock().remove(pk);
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
            let gate = route_gate(&qhash);
            let mut opening = gate.opening.lock();
            // The committed tombstone excludes new admissions. Wait only for
            // this generation, releasing the stripe during the wait.
            while opening.contains_key(&qhash) {
                gate.drained.wait(&mut opening);
            }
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
            let _route = route_gate(&qhash).opening.lock();
            self.store_router
                .unpin_queue(queue.storage_key.as_bytes())
                .map_err(SqsError::from_model_error)?;
        }

        // 4. Remove the durable catalog tombstone last so retries remain possible on error.
        self.catalog.delete_queue_tombstone(&queue)?;

        // Detach the lifecycle gate entry while leaving `*lifecycle.state == Deleting` on this Arc
        // so any concurrent opener waiting on the old Arc wakes up to `Deleting` and fails closed.
        let state = lifecycle.state.write();
        if *state == QueueLifecycle::Deleting(queue.generation) {
            self.queue_locks.lock().remove(&queue.pk);
        }
        Ok(())
    }
}
