use super::super::Connection;
use super::{CatalogTimings, RemoteCatalogLease, acquire_remote_lease};
use model::{CachePadded, DatasetId, Result};
use parking_lot::{Mutex, RwLock};
use std::{
    collections::HashMap,
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

const LEASE_SHARDS: usize = 16;

#[inline]
fn shard_index(dataset: DatasetId) -> usize {
    (dataset.0 as usize) & (LEASE_SHARDS - 1)
}

/// Reference-counted handle to a coalesced gateway-side dataset lease.
pub(super) struct SharedDatasetLease {
    slot: Arc<SharedLeaseSlot>,
}

impl Drop for SharedDatasetLease {
    fn drop(&mut self) {
        let now_ms = elapsed_ms(self.slot.epoch_start);
        self.slot.last_idle_ms.fetch_max(now_ms, Ordering::Release);
        let prev = self.slot.active_refs.fetch_sub(1, Ordering::SeqCst);
        if prev == 1 && self.slot.retired.load(Ordering::SeqCst) {
            offload_release_slot(Arc::clone(&self.slot));
        }
    }
}

fn offload_release_slot(slot: Arc<SharedLeaseSlot>) {
    if let Ok(rt) = crate::rpc::rpc_runtime() {
        rt.spawn_blocking(move || retire_and_release_slot(&slot));
    }
}

struct SlotRemoteLease {
    lease: RemoteCatalogLease,
    renew_at: Instant,
    expires_at: Instant,
}

impl SlotRemoteLease {
    fn from_granted(lease: RemoteCatalogLease, granted_ttl_ms: u32) -> (Self, Instant) {
        // A delayed reply cannot extend a server grant.
        let now = lease.requested_at;
        let ttl = Duration::from_millis(u64::from(granted_ttl_ms.max(1)));
        let renew_delay = (ttl / 2).max(Duration::from_millis(5));
        let expires_at = now + ttl;
        (
            Self {
                lease,
                renew_at: now + renew_delay,
                expires_at,
            },
            expires_at,
        )
    }
}

struct SharedLeaseSlot {
    dataset: DatasetId,
    connection: Connection,
    timings: CatalogTimings,
    epoch_start: Instant,
    active_refs: AtomicUsize,
    retired: AtomicBool,
    valid_until_ms: AtomicU64,
    last_idle_ms: AtomicU64,
    renew_in_flight: AtomicBool,
    lease_op_lock: Mutex<()>,
    inner: Mutex<Option<SlotRemoteLease>>,
    maintainer_notify: Arc<tokio::sync::Notify>,
}

impl SharedLeaseSlot {
    fn new(
        dataset: DatasetId,
        connection: Connection,
        timings: CatalogTimings,
        epoch_start: Instant,
        maintainer_notify: Arc<tokio::sync::Notify>,
    ) -> Self {
        Self {
            dataset,
            connection,
            timings,
            epoch_start,
            active_refs: AtomicUsize::new(0),
            retired: AtomicBool::new(false),
            valid_until_ms: AtomicU64::new(0),
            last_idle_ms: AtomicU64::new(elapsed_ms(epoch_start)),
            renew_in_flight: AtomicBool::new(false),
            lease_op_lock: Mutex::new(()),
            inner: Mutex::new(None),
            maintainer_notify,
        }
    }

    fn mark_retired(&self) {
        self.retired.store(true, Ordering::SeqCst);
        self.valid_until_ms.store(0, Ordering::Release);
    }

    // Caller holds the shard write guard. An explicit flush also joins a
    // pending release, while the maintainer claims only the idle period it saw.
    fn retire_if_idle(&self, observed: Option<u64>) -> bool {
        if self.active_refs.load(Ordering::SeqCst) != 0
            || observed.is_some_and(|since| {
                self.last_idle_ms.load(Ordering::Acquire) != since
                    || self.retired.load(Ordering::SeqCst)
            })
        {
            return false;
        }
        self.mark_retired();
        true
    }

    fn install_remote(
        &self,
        lease: RemoteCatalogLease,
        granted_ttl_ms: u32,
    ) -> Option<SlotRemoteLease> {
        let (remote, expires_at) = SlotRemoteLease::from_granted(lease, granted_ttl_ms);
        let old = self.inner.lock().replace(remote);
        self.valid_until_ms
            .store(ms_since(self.epoch_start, expires_at), Ordering::Release);
        old
    }
}

type LeaseShardMap = HashMap<DatasetId, Arc<SharedLeaseSlot>>;

pub(super) struct SharedLeaseManager {
    timings: CatalogTimings,
    epoch_start: Instant,
    shards: [CachePadded<RwLock<LeaseShardMap>>; LEASE_SHARDS],
    maintainer_started: AtomicBool,
    maintainer_notify: Arc<tokio::sync::Notify>,
}

impl SharedLeaseManager {
    pub(super) fn new(timings: CatalogTimings) -> Self {
        Self {
            timings,
            epoch_start: Instant::now(),
            shards: std::array::from_fn(|_| CachePadded::new(RwLock::new(HashMap::new()))),
            maintainer_started: AtomicBool::new(false),
            maintainer_notify: Arc::new(tokio::sync::Notify::new()),
        }
    }

    fn ensure_maintainer(self: &Arc<Self>) {
        if self
            .maintainer_started
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
            && let Ok(rt) = crate::rpc::rpc_runtime()
        {
            let weak = Arc::downgrade(self);
            let notify = Arc::clone(&self.maintainer_notify);
            let timings = self.timings;
            rt.spawn(run_maintainer(weak, notify, timings));
        }
    }

    pub(super) fn try_fast_enter(&self, dataset: DatasetId) -> Option<SharedDatasetLease> {
        // Both admission paths hold the shard read guard until they own a
        // reference. Idle retirement takes the write side.
        let shard = self.shards[shard_index(dataset)].read();
        let slot = shard.get(&dataset)?;
        let now_ms = elapsed_ms(slot.epoch_start);
        if slot.retired.load(Ordering::SeqCst)
            || now_ms >= slot.valid_until_ms.load(Ordering::Acquire)
        {
            return None;
        }
        slot.active_refs.fetch_add(1, Ordering::SeqCst);
        let guard = SharedDatasetLease {
            slot: Arc::clone(slot),
        };
        drop(shard);
        (!guard.slot.retired.load(Ordering::SeqCst)
            && elapsed_ms(guard.slot.epoch_start)
                < guard.slot.valid_until_ms.load(Ordering::Acquire))
        .then_some(guard)
    }

    fn get_or_insert_slot(
        &self,
        connection: &Connection,
        dataset: DatasetId,
    ) -> Arc<SharedLeaseSlot> {
        let shard = &self.shards[shard_index(dataset)];
        if let Some(existing) = shard.read().get(&dataset) {
            return Arc::clone(existing);
        }
        let mut guard = shard.write();
        if let Some(existing) = guard.get(&dataset) {
            return Arc::clone(existing);
        }
        let slot = Arc::new(SharedLeaseSlot::new(
            dataset,
            connection.clone(),
            self.timings,
            self.epoch_start,
            Arc::clone(&self.maintainer_notify),
        ));
        guard.insert(dataset, Arc::clone(&slot));
        slot
    }

    pub(super) fn enter_with_grant(
        self: &Arc<Self>,
        connection: &Connection,
        dataset: DatasetId,
        lease: RemoteCatalogLease,
        granted_ttl_ms: u32,
    ) -> Result<SharedDatasetLease> {
        if let Some(lease) = self.try_fast_enter(dataset) {
            return Ok(lease);
        }
        self.ensure_maintainer();
        loop {
            let slot = self.get_or_insert_slot(connection, dataset);
            let op = slot.lease_op_lock.lock();
            let shard = self.shards[shard_index(dataset)].read();
            if slot.retired.load(Ordering::SeqCst) {
                // Complete a queued eviction before installing a replacement.
                drop(shard);
                drop(op);
                self.release_slot(&slot);
                continue;
            }
            let now = Instant::now();
            let has_valid = slot
                .inner
                .lock()
                .as_ref()
                .is_some_and(|remote| now < remote.expires_at);
            let old = if has_valid {
                None
            } else {
                if lease.requested_at.elapsed() >= Duration::from_millis(u64::from(granted_ttl_ms))
                {
                    return Err(model::Error::Conflict(
                        "catalog grant expired during admission".into(),
                    ));
                }
                slot.install_remote(lease, granted_ttl_ms)
            };
            slot.active_refs.fetch_add(1, Ordering::SeqCst);
            drop(shard);
            drop(op);
            if !has_valid {
                slot.maintainer_notify.notify_one();
            }
            drop(old);
            return Ok(SharedDatasetLease { slot });
        }
    }

    pub(super) fn invalidate_and_release(&self, dataset: DatasetId) {
        let slot = self.shards[shard_index(dataset)]
            .read()
            .get(&dataset)
            .cloned();
        if let Some(slot) = slot {
            self.release_slot(&slot);
        }
    }

    fn release_slot(&self, slot: &Arc<SharedLeaseSlot>) {
        // Keep the slot discoverable until the Agent has answered the release.
        // An exclusive operation can then join an in-flight idle eviction.
        retire_and_release_slot(slot);
        self.remove_if_same(slot.dataset, slot);
    }

    pub(super) fn release_all_idle(&self) {
        for shard in &self.shards {
            let idle: Vec<_> = shard
                .write()
                .values()
                .filter(|slot| slot.retire_if_idle(None))
                .cloned()
                .collect();
            for slot in idle {
                self.release_slot(&slot);
            }
        }
    }

    pub(super) fn retire_all(&self) {
        for shard in &self.shards {
            let slots = std::mem::take(&mut *shard.write());
            for slot in slots.into_values() {
                retire_and_release_slot(&slot);
            }
        }
    }

    fn remove_if_same(&self, dataset: DatasetId, slot: &Arc<SharedLeaseSlot>) {
        let mut guard = self.shards[shard_index(dataset)].write();
        if guard
            .get(&dataset)
            .is_some_and(|cur| Arc::ptr_eq(cur, slot))
        {
            guard.remove(&dataset);
        }
    }
}

impl Drop for SharedLeaseManager {
    fn drop(&mut self) {
        self.maintainer_notify.notify_one();
        let mut leases = Vec::new();
        for shard in &self.shards {
            let slots = std::mem::take(&mut *shard.write());
            for slot in slots.into_values() {
                slot.mark_retired();
                if let Some(remote) = slot.inner.lock().take() {
                    leases.push(remote.lease);
                }
            }
        }
        if leases.is_empty() {
            return;
        }
        if tokio::runtime::Handle::try_current().is_ok() {
            if let Ok(rt) = crate::rpc::rpc_runtime() {
                rt.spawn_blocking(move || {
                    for lease in leases {
                        let _ = lease.release();
                    }
                });
            }
        } else {
            for lease in leases {
                let _ = lease.release();
            }
        }
    }
}

fn retire_and_release_slot(slot: &SharedLeaseSlot) {
    let _op = slot.lease_op_lock.lock();
    slot.mark_retired();
    if slot.active_refs.load(Ordering::SeqCst) == 0 {
        let remote = slot.inner.lock().take();
        if let Some(remote) = remote {
            let _ = remote.lease.release();
        }
    }
}

/// Nominal maintainer tick: `min(grace/2, ttl/4)` clamped to `[5ms, 250ms]`.
fn maintainer_tick(timings: &CatalogTimings) -> Duration {
    let half_grace = timings.grace_period / 2;
    let quarter_ttl = Duration::from_millis(u64::from(timings.lease_ttl_ms) / 4);
    half_grace
        .min(quarter_ttl)
        .clamp(Duration::from_millis(5), Duration::from_millis(250))
}

async fn run_maintainer(
    weak_mgr: Weak<SharedLeaseManager>,
    notify: Arc<tokio::sync::Notify>,
    timings: CatalogTimings,
) {
    let tick = maintainer_tick(&timings);
    // Deadline-bounded jitter never exceeds `tick` (`<= ttl/4`), preserving the renewal
    // safety margin while desynchronizing maintainers across nodes.
    let mut schedule = model::JitterSchedule::new_default(tick);

    loop {
        tokio::select! {
            _ = tokio::time::sleep(schedule.next_bounded_interval()) => {}
            _ = notify.notified() => {}
        }
        let Some(mgr) = weak_mgr.upgrade() else {
            break;
        };
        let now = Instant::now();
        for slot in mgr.snapshot() {
            mgr.maintain(
                slot,
                now,
                #[cfg(test)]
                |_| {},
            );
        }
    }
}

impl SharedLeaseManager {
    fn snapshot(&self) -> Vec<Arc<SharedLeaseSlot>> {
        self.shards
            .iter()
            .flat_map(|shard| shard.read().values().cloned().collect::<Vec<_>>())
            .collect()
    }

    fn maintain(
        self: &Arc<Self>,
        slot: Arc<SharedLeaseSlot>,
        now: Instant,
        #[cfg(test)] mut on_retire: impl FnMut(bool),
    ) -> Option<tokio::task::JoinHandle<()>> {
        if slot.active_refs.load(Ordering::SeqCst) == 0 {
            let idle_since = slot.last_idle_ms.load(Ordering::Acquire);
            let idle = ms_since(self.epoch_start, now).saturating_sub(idle_since);
            if Duration::from_millis(idle) < self.timings.grace_period {
                return None;
            }
            #[cfg(test)]
            on_retire(false);
            // A reader may have both entered and left since the scan. Only
            // claim the same idle period, without waiting on the runtime thread.
            let rt = crate::rpc::rpc_runtime().ok()?;
            let shard = self.shards[shard_index(slot.dataset)].try_write()?;
            if !slot.retire_if_idle(Some(idle_since)) {
                return None;
            }
            drop(shard);
            #[cfg(test)]
            on_retire(true);
            let mgr = Arc::clone(self);
            return Some(rt.spawn_blocking(move || mgr.release_slot(&slot)));
        }

        let needs_renew = slot
            .inner
            .lock()
            .as_ref()
            .is_some_and(|remote| now >= remote.renew_at);
        if needs_renew
            && slot
                .renew_in_flight
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            let mgr = Arc::downgrade(self);
            let rt = crate::rpc::rpc_runtime().ok()?;
            return Some(rt.spawn_blocking(move || renew_slot(mgr, &slot)));
        }
        None
    }
}

struct FlagReset<'a>(&'a AtomicBool);
impl Drop for FlagReset<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

fn renew_slot(weak_mgr: Weak<SharedLeaseManager>, slot: &Arc<SharedLeaseSlot>) {
    let _reset = FlagReset(&slot.renew_in_flight);
    let _op_guard = slot.lease_op_lock.lock();
    if slot.retired.load(Ordering::SeqCst) || slot.active_refs.load(Ordering::SeqCst) == 0 {
        return;
    }
    match acquire_remote_lease(&slot.connection, slot.dataset, slot.timings.lease_ttl_ms) {
        Ok((new_lease, granted_ttl_ms)) => {
            if slot.retired.load(Ordering::SeqCst) {
                let _ = new_lease.release();
                return;
            }
            let old = slot.install_remote(new_lease, granted_ttl_ms);
            drop(_op_guard);
            if let Some(old) = old {
                let _ = old.lease.release();
            }
        }
        Err(_) => {
            slot.mark_retired();
            if let Some(mgr) = weak_mgr.upgrade() {
                mgr.remove_if_same(slot.dataset, slot);
            }
        }
    }
}

fn elapsed_ms(epoch_start: Instant) -> u64 {
    ms_since(epoch_start, Instant::now())
}

fn ms_since(epoch_start: Instant, instant: Instant) -> u64 {
    instant
        .saturating_duration_since(epoch_start)
        .as_millis()
        .min(u64::MAX as u128) as u64
}

#[test]
fn bucket_admission_across_idle_eviction() -> Result<()> {
    use crate::{
        CatalogClient, CatalogServices, ClientConfig, MultiplexServices, ServerConfig,
        start_multiplex,
    };
    use contracts::containers::{Container, Create, Directory, Kind};
    use contracts_test_support::MemCatalog;

    #[derive(Default)]
    struct Agent(Arc<Mutex<Vec<i32>>>);
    struct Grant(i32, Arc<Mutex<Vec<i32>>>);
    impl Drop for Grant {
        fn drop(&mut self) {
            self.1.lock().push(-self.0);
        }
    }
    impl Directory for Agent {
        fn containers(&self, kind: Kind) -> Result<Vec<Container>> {
            MemCatalog::buckets(&["bucket"]).containers(kind)
        }
        fn create(&self, _: Create) -> Result<Container> {
            unreachable!()
        }
        fn delete(&self, _: Kind, _: &str, _: u64) -> Result<()> {
            unreachable!()
        }
        fn enter(&self, _: DatasetId) -> Result<Box<dyn Send + Sync>> {
            let mut events = self.0.lock();
            let id = events.iter().filter(|e| **e > 0).count() as i32 + 1;
            events.push(id);
            Ok(Box::new(Grant(id, self.0.clone())))
        }
    }

    let token = "loopback-catalog-admission-test-bearer";
    for order in ["cached", "fresh", "finished", "evicted"] {
        let agent = Arc::new(Agent::default());
        let services = MultiplexServices::new().with_catalog(CatalogServices::new(agent.clone()));
        let server = start_multiplex(ServerConfig::loopback(0, token), services)?;
        let mut client = CatalogClient::with_config(ClientConfig::new(server.address(), token))?;
        // Drive maintenance at explicit deadlines, with admission on either side of retirement.
        let mgr = Arc::get_mut(&mut client.shared).unwrap();
        let leases = Arc::get_mut(&mut mgr.leases).unwrap();
        leases.epoch_start -= leases.timings.grace_period;
        leases.maintainer_started.store(true, Ordering::Release);
        let mgr = &client.shared.leases;
        let admit = || client.admit_bucket("bucket").unwrap();
        drop(admit());
        let slot = mgr.snapshot().pop().unwrap();
        slot.last_idle_ms.store(0, Ordering::Release);
        if order == "fresh" {
            slot.valid_until_ms.store(0, Ordering::Release);
            slot.inner.lock().as_mut().unwrap().expires_at = Instant::now();
        }
        let rt = crate::rpc::rpc_runtime()?;
        let mut read = None;
        let pending = mgr.maintain(slot, Instant::now(), |retired| {
            if order == "finished" && !retired {
                drop(admit());
            } else if (order == "evicted") == retired {
                read = Some(admit());
            }
        });
        if let Some(job) = pending {
            rt.block_on(job).unwrap();
        }
        let read = read.unwrap_or_else(admit);
        let advance = |delay| {
            for slot in mgr.snapshot() {
                if let Some(job) = mgr.maintain(slot, Instant::now() + delay, |_| {}) {
                    rt.block_on(job).unwrap();
                }
            }
        };
        advance(Duration::from_millis(
            u64::from(mgr.timings.lease_ttl_ms) / 2,
        ));
        let expected: &[i32] = match order {
            "fresh" | "evicted" => &[1, 2, -1, 3, -2, -3],
            _ => &[1, 2, -1, -2],
        };
        assert_eq!(*agent.0.lock(), expected[..expected.len() - 1], "{order}");
        drop(read);
        advance(mgr.timings.grace_period);
        assert_eq!(*agent.0.lock(), expected, "{order}");
        server.shutdown()?;
    }
    Ok(())
}
