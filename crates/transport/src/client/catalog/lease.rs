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
pub struct SharedDatasetLease {
    slot: Arc<SharedLeaseSlot>,
}

impl Drop for SharedDatasetLease {
    fn drop(&mut self) {
        let now_ms = elapsed_ms(self.slot.epoch_start);
        self.slot.last_idle_ms.store(now_ms, Ordering::Release);
        let prev = self.slot.active_refs.fetch_sub(1, Ordering::SeqCst);
        if prev == 1 && self.slot.retired.load(Ordering::SeqCst) {
            offload_release_slot(Arc::clone(&self.slot));
        }
    }
}

fn offload_release_slot(slot: Arc<SharedLeaseSlot>) {
    if let Ok(rt) = crate::rpc::rpc_runtime() {
        rt.spawn_blocking(move || {
            let remote = slot.inner.lock().take();
            if let Some(remote) = remote {
                let _ = remote.lease.release();
            }
        });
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
        let slot = self.shards[shard_index(dataset)]
            .read()
            .get(&dataset)
            .cloned()?;
        let now_ms = elapsed_ms(slot.epoch_start);
        if slot.retired.load(Ordering::SeqCst)
            || now_ms >= slot.valid_until_ms.load(Ordering::Acquire)
        {
            return None;
        }
        slot.active_refs.fetch_add(1, Ordering::SeqCst);
        let after_ms = elapsed_ms(slot.epoch_start);
        if !slot.retired.load(Ordering::SeqCst)
            && after_ms < slot.valid_until_ms.load(Ordering::Acquire)
        {
            return Some(SharedDatasetLease { slot });
        }
        let prev = slot.active_refs.fetch_sub(1, Ordering::SeqCst);
        if prev == 1 && slot.retired.load(Ordering::SeqCst) {
            offload_release_slot(slot);
        }
        None
    }

    fn get_or_insert_slot(
        &self,
        connection: &Connection,
        dataset: DatasetId,
    ) -> Arc<SharedLeaseSlot> {
        let shard = &self.shards[shard_index(dataset)];
        if let Some(existing) = shard.read().get(&dataset)
            && !existing.retired.load(Ordering::SeqCst)
        {
            return Arc::clone(existing);
        }
        let mut guard = shard.write();
        if let Some(existing) = guard.get(&dataset)
            && !existing.retired.load(Ordering::SeqCst)
        {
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

    pub(super) fn enter(
        self: &Arc<Self>,
        connection: &Connection,
        dataset: DatasetId,
    ) -> Result<SharedDatasetLease> {
        self.enter_with_grant(connection, dataset, None)
    }

    pub(super) fn enter_with_grant(
        self: &Arc<Self>,
        connection: &Connection,
        dataset: DatasetId,
        mut grant: Option<(RemoteCatalogLease, u32)>,
    ) -> Result<SharedDatasetLease> {
        if let Some(lease) = self.try_fast_enter(dataset) {
            return Ok(lease);
        }
        self.ensure_maintainer();
        loop {
            let slot = self.get_or_insert_slot(connection, dataset);
            let _op_guard = slot.lease_op_lock.lock();
            if slot.retired.load(Ordering::SeqCst) {
                continue;
            }
            let now = Instant::now();
            let has_valid = slot
                .inner
                .lock()
                .as_ref()
                .is_some_and(|remote| now < remote.expires_at);
            if has_valid {
                slot.active_refs.fetch_add(1, Ordering::SeqCst);
                if !slot.retired.load(Ordering::SeqCst) {
                    return Ok(SharedDatasetLease {
                        slot: Arc::clone(&slot),
                    });
                }
                let prev = slot.active_refs.fetch_sub(1, Ordering::SeqCst);
                if prev == 1 {
                    offload_release_slot(Arc::clone(&slot));
                }
                continue;
            }
            let (lease, granted_ttl_ms) = match grant.take() {
                Some(grant) => grant,
                None => acquire_remote_lease(&slot.connection, dataset, slot.timings.lease_ttl_ms)?,
            };
            if slot.retired.load(Ordering::SeqCst) {
                let _ = lease.release();
                continue;
            }
            if lease.requested_at.elapsed() >= Duration::from_millis(u64::from(granted_ttl_ms)) {
                return Err(model::Error::Conflict(
                    "catalog grant expired during admission".into(),
                ));
            }
            let old = slot.install_remote(lease, granted_ttl_ms);
            slot.active_refs.fetch_add(1, Ordering::SeqCst);
            slot.maintainer_notify.notify_one();
            drop(_op_guard);
            if let Some(old) = old {
                drop(old.lease);
            }
            return Ok(SharedDatasetLease { slot });
        }
    }

    pub(super) fn invalidate_and_release(&self, dataset: DatasetId) {
        let slot = self.shards[shard_index(dataset)].write().remove(&dataset);
        if let Some(slot) = slot {
            retire_and_release_slot(&slot);
        }
    }

    pub(super) fn release_all_idle(&self) {
        for shard in &self.shards {
            let idle_datasets: Vec<DatasetId> = {
                let guard = shard.read();
                guard
                    .iter()
                    .filter(|(_, slot)| slot.active_refs.load(Ordering::SeqCst) == 0)
                    .map(|(&ds, _)| ds)
                    .collect()
            };
            if idle_datasets.is_empty() {
                continue;
            }
            let mut to_release = Vec::with_capacity(idle_datasets.len());
            {
                let mut guard = shard.write();
                for ds in idle_datasets {
                    if guard
                        .get(&ds)
                        .is_some_and(|slot| slot.active_refs.load(Ordering::SeqCst) == 0)
                        && let Some(slot) = guard.remove(&ds)
                    {
                        to_release.push(slot);
                    }
                }
            }
            for slot in to_release {
                retire_and_release_slot(&slot);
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

fn retire_and_release_slot(slot: &Arc<SharedLeaseSlot>) {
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
    let grace_ms = timings.grace_period.as_millis().min(u64::MAX as u128) as u64;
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
        let snapshot: Vec<(DatasetId, Arc<SharedLeaseSlot>)> = mgr
            .shards
            .iter()
            .flat_map(|shard| {
                let guard = shard.read();
                guard
                    .iter()
                    .map(|(&ds, s)| (ds, Arc::clone(s)))
                    .collect::<Vec<_>>()
            })
            .collect();
        let now = Instant::now();
        let now_ms = elapsed_ms(mgr.epoch_start);

        for (dataset, slot) in snapshot {
            if slot.active_refs.load(Ordering::SeqCst) == 0 {
                let idle_since = slot.last_idle_ms.load(Ordering::Acquire);
                if now_ms.saturating_sub(idle_since) >= grace_ms {
                    slot.mark_retired();
                    mgr.remove_if_same(dataset, &slot);
                    if slot.active_refs.load(Ordering::SeqCst) == 0 {
                        offload_release_slot(slot);
                    }
                }
                continue;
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
                && let Ok(rt) = crate::rpc::rpc_runtime()
            {
                let weak_for_renew = Arc::downgrade(&mgr);
                let slot_c = Arc::clone(&slot);
                rt.spawn_blocking(move || {
                    renew_slot(weak_for_renew, &slot_c);
                });
            }
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ClientConfig;
    use std::{
        net::{Ipv4Addr, SocketAddr},
        sync::Barrier,
        thread,
    };

    #[test]
    fn shared_lease_manager_16_shards_concurrent_insert_lookup_and_cleanup() -> Result<()> {
        let mgr = Arc::new(SharedLeaseManager::new(CatalogTimings::default()));
        let conn = Connection::peer(
            ClientConfig::new(
                SocketAddr::from((Ipv4Addr::LOCALHOST, 17300)),
                "lease-16-shard-test-token-32bytes!",
            ),
            None,
        )?;
        let barrier = Arc::new(Barrier::new(16));

        let slots: Vec<Arc<SharedLeaseSlot>> = thread::scope(|scope| {
            let handles: Vec<_> = (0..16)
                .map(|idx| {
                    let m = Arc::clone(&mgr);
                    let c = conn.clone();
                    let b = Arc::clone(&barrier);
                    scope.spawn(move || {
                        b.wait();
                        let s1 = m.get_or_insert_slot(&c, DatasetId(42));
                        let s2 = m.get_or_insert_slot(&c, DatasetId(100 + idx as u64));
                        (s1, s2)
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap().0).collect()
        });

        for slot in &slots {
            assert!(Arc::ptr_eq(&slots[0], slot));
        }
        let total_len: usize = mgr.shards.iter().map(|shard| shard.read().len()).sum();
        assert_eq!(total_len, 17);
        for shard in &mgr.shards {
            assert!(!shard.read().is_empty());
        }
        assert!(mgr.try_fast_enter(DatasetId(42)).is_none());

        mgr.invalidate_and_release(DatasetId(42));
        assert!(slots[0].retired.load(Ordering::SeqCst));
        let after_invalidate: usize = mgr.shards.iter().map(|shard| shard.read().len()).sum();
        assert_eq!(after_invalidate, 16);

        mgr.release_all_idle();
        let after_release: usize = mgr.shards.iter().map(|shard| shard.read().len()).sum();
        assert_eq!(after_release, 0);
        Ok(())
    }

    #[test]
    fn maintainer_jitter_never_exceeds_renewal_safety_margin() {
        let defaults = CatalogTimings::default();
        let cases = [
            (0u32, Duration::ZERO),
            (1, Duration::from_millis(1)),
            (40, Duration::from_millis(30)),
            (defaults.lease_ttl_ms, defaults.grace_period),
            (u32::MAX, Duration::MAX),
        ];
        for (seed, (lease_ttl_ms, grace_period)) in cases.into_iter().enumerate() {
            let timings = CatalogTimings {
                lease_ttl_ms,
                grace_period,
                ..CatalogTimings::default()
            };
            let tick = maintainer_tick(&timings);
            assert!((Duration::from_millis(5)..=Duration::from_millis(250)).contains(&tick));
            let floor = tick * 8 / 10;
            let mut a =
                model::JitterSchedule::from_seed(tick, model::DEFAULT_JITTER_BPS, seed as u64);
            let mut b =
                model::JitterSchedule::from_seed(tick, model::DEFAULT_JITTER_BPS, seed as u64);
            for _ in 0..2_000 {
                let wait = a.next_bounded_interval();
                assert_eq!(
                    wait,
                    b.next_bounded_interval(),
                    "seeded schedule must be deterministic"
                );
                assert!(
                    (floor..=tick).contains(&wait),
                    "wait {wait:?} outside [{floor:?}, {tick:?}]"
                );
                if lease_ttl_ms >= 20 {
                    let half_ttl = Duration::from_millis(u64::from(lease_ttl_ms) / 2);
                    assert!(wait <= half_ttl, "wait {wait:?} breaks ttl/2 margin");
                }
            }
        }
    }
}
