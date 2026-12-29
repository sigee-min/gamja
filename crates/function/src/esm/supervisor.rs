//! Source-agnostic Event Source Mapping supervisor with multi-replica lease coordination,
//! bounded concurrency, exponential error backoff, and clean shutdown drain.

use super::{
    poller::EventSourcePoller,
    worker::{WorkerState, run_esm_worker},
};
use crate::{ports::EsmLeaseRequest, store::PlatformFunctionMetadataStore};
use model::time::{Clock, SystemClock};
use std::{
    collections::{HashMap, HashSet, hash_map::Entry},
    future::Future,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{sync::watch, task::JoinHandle, time::Instant};
use tokio_util::sync::CancellationToken;

const COMPONENT: &str = "gamja-function-esm";
const ENABLED_PAGE_SIZE: usize = 100;
const FORCE_ABORT_GRACE: Duration = Duration::from_millis(50);

/// Tuning knobs for [`EsmSupervisor`].
#[derive(Clone, Debug)]
pub struct EsmSupervisorConfig {
    /// Unique identifier for this `gw-function` replica (used as `lease_owner`).
    pub owner_id: String,
    /// Interval between metadata reconciliation and lease renewal sweeps.
    pub reconcile_interval: Duration,
    /// Lease duration acquired/renewed on each enabled ESM row.
    pub lease_ttl: Duration,
    /// Node-wide per-ESM concurrency cap (bounded by isolate budget).
    pub node_max_concurrency: usize,
    /// Initial backoff after a poll/invocation/permission error.
    pub initial_backoff: Duration,
    /// Maximum exponential backoff on repeated errors.
    pub max_backoff: Duration,
}

impl EsmSupervisorConfig {
    pub(super) fn retry_delay(&self, failures: u32) -> Duration {
        self.initial_backoff
            .saturating_mul(1u32 << failures.saturating_sub(1).min(30))
            .min(self.max_backoff)
    }
    pub fn from_gateway(owner_id: String, max_isolates: usize) -> Self {
        Self {
            owner_id,
            reconcile_interval: Duration::from_secs(1),
            lease_ttl: Duration::from_secs(15),
            node_max_concurrency: max_isolates.max(1),
            initial_backoff: Duration::from_secs(1),
            max_backoff: Duration::from_secs(30),
        }
    }
}

struct AbortOnDrop(Option<JoinHandle<()>>);

impl AbortOnDrop {
    fn new(handle: JoinHandle<()>) -> Self {
        Self(Some(handle))
    }

    fn is_finished(&self) -> bool {
        self.0.as_ref().is_none_or(JoinHandle::is_finished)
    }

    fn poll_join(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let Some(handle) = self.0.as_mut() else {
            return Poll::Ready(());
        };
        if Pin::new(handle).poll(cx).is_ready() {
            self.0 = None;
            return Poll::Ready(());
        }
        Poll::Pending
    }

    async fn join_mut(&mut self) {
        if let Some(handle) = self.0.as_mut() {
            let _ = handle.await;
        }
        self.0 = None;
    }
}

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

struct WorkerSlot {
    namespace: String,
    uuid: String,
    config_tx: watch::Sender<WorkerState>,
    lease_expires_at_ms: u64,
    handle: AbortOnDrop,
}

enum LeaseRenewal {
    Renewed,
    Lost,
    Expired,
    TransientError,
}

struct ActiveWorker {
    slot: WorkerSlot,
    cancel: CancellationToken,
}

struct DrainingWorker {
    slot: WorkerSlot,
    release_lease: bool,
}

/// Running ESM supervisor task with graceful cancellation and batch drain.
pub struct EsmSupervisor {
    cancel: CancellationToken,
    shutdown_tx: watch::Sender<Option<Instant>>,
    handle: AbortOnDrop,
}

impl EsmSupervisor {
    pub fn spawn(
        store: Arc<PlatformFunctionMetadataStore>,
        pollers: Vec<Arc<dyn EventSourcePoller>>,
        config: EsmSupervisorConfig,
    ) -> Self {
        Self::spawn_with_clock(store, pollers, config, Arc::new(SystemClock))
    }

    pub fn spawn_with_clock(
        store: Arc<PlatformFunctionMetadataStore>,
        pollers: Vec<Arc<dyn EventSourcePoller>>,
        config: EsmSupervisorConfig,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let cancel = CancellationToken::new();
        let loop_cancel = cancel.clone();
        let (shutdown_tx, shutdown_rx) = watch::channel(None);
        let handle = tokio::spawn(async move {
            Supervisor::new(store, pollers, config, clock, shutdown_rx)
                .run(loop_cancel)
                .await;
        });
        Self {
            cancel,
            shutdown_tx,
            handle: AbortOnDrop::new(handle),
        }
    }

    /// Stop discovery and drain batches, status writes and leases within one budget.
    /// Forced cancellation allows 50 ms total for worker joins. Unreleased leases expire.
    pub async fn shutdown(mut self, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        self.shutdown_tx.send_replace(Some(deadline));
        self.cancel.cancel();
        self.handle.join_mut().await;
    }
}

impl Drop for EsmSupervisor {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

struct Supervisor {
    store: Arc<PlatformFunctionMetadataStore>,
    pollers: Vec<Arc<dyn EventSourcePoller>>,
    config: EsmSupervisorConfig,
    clock: Arc<dyn Clock>,
    lease_ttl_ms: u64,
    shutdown: watch::Receiver<Option<Instant>>,
}

#[derive(Default)]
struct Workers {
    active: HashMap<(String, String), ActiveWorker>,
    draining: HashMap<(String, String), DrainingWorker>,
}

impl Supervisor {
    fn new(
        store: Arc<PlatformFunctionMetadataStore>,
        pollers: Vec<Arc<dyn EventSourcePoller>>,
        config: EsmSupervisorConfig,
        clock: Arc<dyn Clock>,
        shutdown: watch::Receiver<Option<Instant>>,
    ) -> Self {
        let lease_ttl_ms = config.lease_ttl.as_millis().max(100) as u64;
        Self {
            store,
            pollers,
            config,
            clock,
            lease_ttl_ms,
            shutdown,
        }
    }

    async fn run(self, cancel: CancellationToken) {
        let mut workers = Workers::default();
        // Blocking table calls may finish after cancellation. Keep every live
        // handle in the maps and discard the interrupted sweep's result.
        tokio::select! {
            biased;
            () = cancel.cancelled() => {}
            () = async {
                loop {
                    self.reconcile_once(&cancel, &mut workers).await;
                    tokio::time::sleep(self.config.reconcile_interval).await;
                }
            } => {}
        }

        let Some(deadline) = *self.shutdown.borrow() else {
            return;
        };
        for (key, worker) in workers.active {
            start_draining(key, worker, true, &mut workers.draining);
        }
        self.shutdown_drain(deadline, workers.draining.into_values().collect())
            .await;
    }

    async fn renew_slot(&self, slot: &mut WorkerSlot, now: u64, warn_msg: &str) -> LeaseRenewal {
        match self
            .store
            .acquire_or_renew_esm_lease(EsmLeaseRequest {
                namespace: &slot.namespace,
                uuid: &slot.uuid,
                owner: &self.config.owner_id,
                now_ms: now,
                ttl_ms: self.lease_ttl_ms,
            })
            .await
        {
            Ok(Some(fresh)) => {
                let expires_at = now.saturating_add(self.lease_ttl_ms);
                slot.lease_expires_at_ms = expires_at;
                let _ = slot.config_tx.send(WorkerState {
                    record: fresh,
                    lease_expires_at_ms: expires_at,
                });
                LeaseRenewal::Renewed
            }
            Ok(None) => LeaseRenewal::Lost,
            Err(err) => {
                model::log::warn(
                    COMPONENT,
                    warn_msg,
                    &[
                        model::log::Field::str("uuid", &slot.uuid),
                        model::log::Field::str("error", err.detail()),
                    ],
                );
                if self.clock.now_ms() >= slot.lease_expires_at_ms {
                    LeaseRenewal::Expired
                } else {
                    LeaseRenewal::TransientError
                }
            }
        }
    }

    async fn renew_draining(&self, worker: &mut DrainingWorker) {
        let now = self.clock.now_ms();
        if !worker.release_lease || now >= worker.slot.lease_expires_at_ms {
            return;
        }
        if matches!(
            self.renew_slot(&mut worker.slot, now, "failed to renew draining ESM lease")
                .await,
            LeaseRenewal::Lost | LeaseRenewal::Expired
        ) {
            worker.release_lease = false;
        }
    }

    async fn shutdown_drain(&self, deadline: Instant, mut remaining: Vec<DrainingWorker>) {
        remaining.sort_by(|a, b| {
            (&a.slot.namespace, &a.slot.uuid).cmp(&(&b.slot.namespace, &b.slot.uuid))
        });
        let half_ttl = self.lease_ttl_ms / 2;
        let now_ms = self.clock.now_ms();
        let needs_immediate_renew = remaining.iter().any(|w| {
            w.release_lease && now_ms.saturating_add(half_ttl) >= w.slot.lease_expires_at_ms
        });
        let mut next_renew = if needs_immediate_renew {
            Instant::now()
        } else {
            Instant::now() + self.config.reconcile_interval
        };

        'drain: while !remaining.is_empty() && Instant::now() < deadline {
            let finished_idx = tokio::select! {
                biased;
                () = tokio::time::sleep_until(deadline) => break 'drain,
                idx = wait_any_worker(&mut remaining) => Some(idx),
                () = tokio::time::sleep_until(next_renew) => None,
            };

            if let Some(idx) = finished_idx {
                let worker = remaining.remove(idx);
                if worker.release_lease {
                    if Instant::now() >= deadline {
                        break 'drain;
                    }
                    let release_fut = self.store.release_esm_lease(
                        &worker.slot.namespace,
                        &worker.slot.uuid,
                        &self.config.owner_id,
                    );
                    if tokio::time::timeout_at(deadline, release_fut)
                        .await
                        .is_err()
                    {
                        model::log::warn(
                            COMPONENT,
                            "timed out releasing ESM lease during shutdown",
                            &[model::log::Field::str("uuid", &worker.slot.uuid)],
                        );
                        break 'drain;
                    }
                }
            } else {
                for worker in &mut remaining {
                    if Instant::now() >= deadline
                        || tokio::time::timeout_at(deadline, self.renew_draining(worker))
                            .await
                            .is_err()
                    {
                        break 'drain;
                    }
                }
                next_renew = Instant::now() + self.config.reconcile_interval;
            }
        }

        // Workers abort their polls at the shared deadline. Allow one grace
        // period for joins, then abort survivors on drop and leave leases to expire.
        let _ = tokio::time::timeout_at(deadline + FORCE_ABORT_GRACE, async {
            for worker in &mut remaining {
                worker.slot.handle.join_mut().await;
            }
        })
        .await;
    }

    async fn reap_finished_draining(&self, workers: &mut Workers) {
        let finished: Vec<(String, String)> = workers
            .draining
            .iter()
            .filter(|(_, w)| w.slot.handle.is_finished())
            .map(|(k, _)| k.clone())
            .collect();
        for key in finished {
            if let Some(mut worker) = workers.draining.remove(&key) {
                worker.slot.handle.join_mut().await;
                if worker.release_lease {
                    let _ = self
                        .store
                        .release_esm_lease(
                            &worker.slot.namespace,
                            &worker.slot.uuid,
                            &self.config.owner_id,
                        )
                        .await;
                }
            }
        }
    }

    fn fence_expired_workers(workers: &mut Workers, now: u64) {
        let expired: Vec<(String, String)> = workers
            .active
            .iter()
            .filter(|(_, w)| now >= w.slot.lease_expires_at_ms)
            .map(|(k, _)| k.clone())
            .collect();
        for key in expired {
            if let Some(worker) = workers.active.remove(&key) {
                start_draining(key, worker, false, &mut workers.draining);
            }
        }
    }

    async fn reconcile_once(&self, root_cancel: &CancellationToken, workers: &mut Workers) {
        self.reap_finished_draining(workers).await;
        workers.active.retain(|_, w| !w.slot.handle.is_finished());

        let enabled = match list_all_enabled(&self.store, root_cancel).await {
            Ok(items) => items,
            Err(err) => {
                model::log::warn(
                    COMPONENT,
                    "failed to list enabled event source mappings",
                    &[model::log::Field::str("error", err.detail())],
                );
                Self::fence_expired_workers(workers, self.clock.now_ms());
                return;
            }
        };

        let mut active_keys = HashSet::with_capacity(enabled.len());
        let now = self.clock.now_ms();

        for leased in enabled {
            if root_cancel.is_cancelled() {
                return;
            }
            let ns = leased.record.namespace.clone();
            let uuid = leased.record.uuid.clone();
            let key = (ns.clone(), uuid.clone());
            active_keys.insert(key.clone());

            let Some(poller) = self
                .pollers
                .iter()
                .find(|p| p.supports(&leased.record.event_source_arn))
                .cloned()
            else {
                continue;
            };

            if let Entry::Occupied(mut worker) = workers.active.entry(key.clone()) {
                let outcome = self
                    .renew_slot(&mut worker.get_mut().slot, now, "failed to renew ESM lease")
                    .await;
                match outcome {
                    LeaseRenewal::Renewed | LeaseRenewal::TransientError => {}
                    LeaseRenewal::Lost | LeaseRenewal::Expired => start_draining(
                        key,
                        worker.remove(),
                        matches!(outcome, LeaseRenewal::Lost),
                        &mut workers.draining,
                    ),
                }
                continue;
            }

            if let Some(worker) = workers.draining.get_mut(&key) {
                self.renew_draining(worker).await;
                continue;
            }

            if !leased.lease.is_available_for(&self.config.owner_id, now) {
                continue;
            }
            let acquired = match self
                .store
                .acquire_or_renew_esm_lease(EsmLeaseRequest {
                    namespace: &ns,
                    uuid: &uuid,
                    owner: &self.config.owner_id,
                    now_ms: now,
                    ttl_ms: self.lease_ttl_ms,
                })
                .await
            {
                Ok(Some(fresh)) => fresh,
                Ok(None) => continue,
                Err(err) => {
                    model::log::warn(
                        COMPONENT,
                        "failed to acquire ESM lease",
                        &[
                            model::log::Field::str("uuid", &uuid),
                            model::log::Field::str("error", err.detail()),
                        ],
                    );
                    continue;
                }
            };

            if root_cancel.is_cancelled() {
                return;
            }
            let expires_at = now.saturating_add(self.lease_ttl_ms);
            let worker_cancel = root_cancel.child_token();
            let (config_tx, config_rx) = watch::channel(WorkerState {
                record: acquired,
                lease_expires_at_ms: expires_at,
            });
            let handle = tokio::spawn(run_esm_worker(
                Arc::clone(&self.store),
                poller,
                config_rx,
                self.config.clone(),
                worker_cancel.clone(),
                self.shutdown.clone(),
                Arc::clone(&self.clock),
            ));
            workers.active.insert(
                key,
                ActiveWorker {
                    slot: WorkerSlot {
                        namespace: ns,
                        uuid,
                        config_tx,
                        lease_expires_at_ms: expires_at,
                        handle: AbortOnDrop::new(handle),
                    },
                    cancel: worker_cancel,
                },
            );
        }

        // Drain any worker whose ESM is no longer Enabled (disabled or deleted) without blocking reconciliation.
        let stale_keys: Vec<(String, String)> = workers
            .active
            .keys()
            .filter(|k| !active_keys.contains(*k))
            .cloned()
            .collect();
        for key in stale_keys {
            if let Some(worker) = workers.active.remove(&key) {
                start_draining(key, worker, true, &mut workers.draining);
            }
        }
    }
}

async fn wait_any_worker(workers: &mut [DrainingWorker]) -> usize {
    std::future::poll_fn(|cx| {
        for (idx, worker) in workers.iter_mut().enumerate() {
            if worker.slot.handle.poll_join(cx).is_ready() {
                return Poll::Ready(idx);
            }
        }
        Poll::Pending
    })
    .await
}

fn start_draining(
    key: (String, String),
    worker: ActiveWorker,
    release_lease: bool,
    draining: &mut HashMap<(String, String), DrainingWorker>,
) {
    worker.cancel.cancel();
    draining.insert(
        key,
        DrainingWorker {
            slot: worker.slot,
            release_lease,
        },
    );
}

async fn list_all_enabled(
    store: &Arc<PlatformFunctionMetadataStore>,
    cancel: &CancellationToken,
) -> crate::FunctionResult<Vec<super::record::LeasedEventSourceMapping>> {
    let mut all = Vec::new();
    let mut marker: Option<String> = None;
    loop {
        let page = store
            .list_enabled_event_source_mappings(marker.as_deref(), ENABLED_PAGE_SIZE)
            .await?;
        let next = if page.has_more {
            page.items.last().map(|item| item.record.uuid.clone())
        } else {
            None
        };
        all.extend(page.items);
        match next {
            Some(m) if !cancel.is_cancelled() => marker = Some(m),
            _ => return Ok(all),
        }
    }
}
