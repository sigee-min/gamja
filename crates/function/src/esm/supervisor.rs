//! Source-agnostic Event Source Mapping supervisor with multi-replica lease coordination,
//! bounded concurrency, exponential error backoff, and clean shutdown drain.

use super::{
    poller::EventSourcePoller,
    worker::{WorkerState, run_esm_worker},
};
use crate::ports::{EsmLeaseRequest, EventSourceMappingStore};
use model::time::{Clock, SystemClock};
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::Duration,
};
use tokio::{
    sync::{oneshot, watch},
    task::JoinHandle,
    time::Instant,
};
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

    async fn join(mut self) {
        if let Some(handle) = self.0.take() {
            let _ = handle.await;
        }
    }

    async fn join_mut(&mut self) {
        if let Some(handle) = self.0.as_mut() {
            let _ = handle.await;
        }
        self.0 = None;
    }

    async fn abort_and_join(mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
            let _ = handle.await;
        }
    }
}

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

struct ActiveWorker {
    namespace: String,
    uuid: String,
    cancel: CancellationToken,
    config_tx: watch::Sender<WorkerState>,
    lease_expires_at_ms: u64,
    handle: AbortOnDrop,
}

struct DrainingWorker {
    namespace: String,
    uuid: String,
    config_tx: watch::Sender<WorkerState>,
    lease_expires_at_ms: u64,
    release_lease: bool,
    handle: AbortOnDrop,
}

/// Running ESM supervisor task with graceful cancellation and batch drain.
pub struct EsmSupervisor {
    cancel: CancellationToken,
    shutdown_tx: Option<oneshot::Sender<Duration>>,
    handle: AbortOnDrop,
}

impl EsmSupervisor {
    pub fn spawn<S>(
        store: Arc<S>,
        pollers: Vec<Arc<dyn EventSourcePoller>>,
        config: EsmSupervisorConfig,
    ) -> Self
    where
        S: EventSourceMappingStore,
    {
        Self::spawn_with_clock(store, pollers, config, Arc::new(SystemClock))
    }

    pub fn spawn_with_clock<S: EventSourceMappingStore>(
        store: Arc<S>,
        pollers: Vec<Arc<dyn EventSourcePoller>>,
        config: EsmSupervisorConfig,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let cancel = CancellationToken::new();
        let loop_cancel = cancel.clone();
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let handle = tokio::spawn(async move {
            supervise_loop(store, pollers, config, loop_cancel, shutdown_rx, clock).await;
        });
        Self {
            cancel,
            shutdown_tx: Some(shutdown_tx),
            handle: AbortOnDrop::new(handle),
        }
    }

    /// Stop discovering new ESMs, cancel all active pollers, drain in-flight batches, and release leases.
    pub async fn shutdown(mut self, timeout: Duration) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(timeout);
        }
        self.cancel.cancel();
        self.handle.join_mut().await;
    }
}

impl Drop for EsmSupervisor {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

async fn supervise_loop<S>(
    store: Arc<S>,
    pollers: Vec<Arc<dyn EventSourcePoller>>,
    config: EsmSupervisorConfig,
    cancel: CancellationToken,
    mut shutdown_rx: oneshot::Receiver<Duration>,
    clock: Arc<dyn Clock>,
) where
    S: EventSourceMappingStore,
{
    let mut state = SupervisorState {
        workers: HashMap::new(),
        draining: HashMap::new(),
        force_abort: CancellationToken::new(),
        lease_ttl_ms: config.lease_ttl.as_millis().max(100) as u64,
    };

    loop {
        reconcile_once(&store, &pollers, &config, &cancel, &mut state, &clock).await;
        tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            () = tokio::time::sleep(config.reconcile_interval) => {}
        }
    }

    let timeout = shutdown_rx.try_recv().unwrap_or(Duration::ZERO);
    for (key, worker) in state.workers.drain() {
        start_draining(key, worker, true, &mut state.draining);
    }

    let deadline = Instant::now() + timeout;
    let mut remaining_workers: Vec<DrainingWorker> = state.draining.into_values().collect();
    remaining_workers.sort_by(|a, b| (&a.namespace, &a.uuid).cmp(&(&b.namespace, &b.uuid)));
    let mut forced = false;
    for mut worker in remaining_workers.drain(..) {
        if !forced
            && Instant::now() < deadline
            && tokio::time::timeout_at(deadline, worker.handle.join_mut())
                .await
                .is_ok()
        {
            if worker.release_lease && Instant::now() < deadline {
                let release_fut =
                    store.release_esm_lease(&worker.namespace, &worker.uuid, &config.owner_id);
                if tokio::time::timeout_at(deadline, release_fut)
                    .await
                    .is_err()
                {
                    model::log::warn(
                        COMPONENT,
                        "timed out releasing ESM lease during shutdown",
                        &[model::log::Field::str("uuid", &worker.uuid)],
                    );
                    forced = true;
                    state.force_abort.cancel();
                }
            }
            continue;
        }
        if !forced {
            forced = true;
            state.force_abort.cancel();
        }
        if tokio::time::timeout(FORCE_ABORT_GRACE, worker.handle.join_mut())
            .await
            .is_err()
        {
            worker.handle.abort_and_join().await;
        }
    }
}

struct SupervisorState {
    workers: HashMap<(String, String), ActiveWorker>,
    draining: HashMap<(String, String), DrainingWorker>,
    force_abort: CancellationToken,
    lease_ttl_ms: u64,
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
            namespace: worker.namespace,
            uuid: worker.uuid,
            config_tx: worker.config_tx,
            lease_expires_at_ms: worker.lease_expires_at_ms,
            release_lease,
            handle: worker.handle,
        },
    );
}

async fn reap_finished_draining<S: EventSourceMappingStore>(
    store: &Arc<S>,
    owner_id: &str,
    draining: &mut HashMap<(String, String), DrainingWorker>,
) {
    let finished: Vec<(String, String)> = draining
        .iter()
        .filter(|(_, w)| w.handle.is_finished())
        .map(|(k, _)| k.clone())
        .collect();
    for key in finished {
        if let Some(worker) = draining.remove(&key) {
            worker.handle.join().await;
            if worker.release_lease {
                let _ = store
                    .release_esm_lease(&worker.namespace, &worker.uuid, owner_id)
                    .await;
            }
        }
    }
}

fn fence_expired_workers(
    now: u64,
    workers: &mut HashMap<(String, String), ActiveWorker>,
    draining: &mut HashMap<(String, String), DrainingWorker>,
) {
    let expired: Vec<(String, String)> = workers
        .iter()
        .filter(|(_, w)| now >= w.lease_expires_at_ms)
        .map(|(k, _)| k.clone())
        .collect();
    for key in expired {
        if let Some(worker) = workers.remove(&key) {
            start_draining(key, worker, false, draining);
        }
    }
}

async fn reconcile_once<S>(
    store: &Arc<S>,
    pollers: &[Arc<dyn EventSourcePoller>],
    config: &EsmSupervisorConfig,
    root_cancel: &CancellationToken,
    state: &mut SupervisorState,
    clock: &Arc<dyn Clock>,
) where
    S: EventSourceMappingStore,
{
    let workers = &mut state.workers;
    let draining = &mut state.draining;
    let lease_ttl_ms = state.lease_ttl_ms;
    let force_abort = &state.force_abort;
    reap_finished_draining(store, &config.owner_id, draining).await;
    workers.retain(|_, w| !w.handle.is_finished());

    let enabled = match list_all_enabled(store).await {
        Ok(items) => items,
        Err(err) => {
            model::log::warn(
                COMPONENT,
                "failed to list enabled event source mappings",
                &[model::log::Field::str("error", err.detail())],
            );
            fence_expired_workers(clock.now_ms(), workers, draining);
            return;
        }
    };

    let mut active_keys = HashSet::with_capacity(enabled.len());
    let now = clock.now_ms();

    for leased in enabled {
        if root_cancel.is_cancelled() {
            return;
        }
        let ns = leased.record.namespace.clone();
        let uuid = leased.record.uuid.clone();
        let key = (ns.clone(), uuid.clone());
        active_keys.insert(key.clone());

        let Some(poller) = pollers
            .iter()
            .find(|p| p.supports(&leased.record.event_source_arn))
            .cloned()
        else {
            continue;
        };

        if let Some(worker) = workers.get_mut(&key) {
            match store
                .acquire_or_renew_esm_lease(EsmLeaseRequest {
                    namespace: &ns,
                    uuid: &uuid,
                    owner: &config.owner_id,
                    now_ms: now,
                    ttl_ms: lease_ttl_ms,
                })
                .await
            {
                Ok(Some(fresh)) => {
                    let expires_at = now.saturating_add(lease_ttl_ms);
                    worker.lease_expires_at_ms = expires_at;
                    let _ = worker.config_tx.send(WorkerState {
                        record: fresh,
                        lease_expires_at_ms: expires_at,
                    });
                }
                Ok(None) => {
                    if let Some(removed) = workers.remove(&key) {
                        start_draining(key, removed, true, draining);
                    }
                }
                Err(err) => {
                    model::log::warn(
                        COMPONENT,
                        "failed to renew ESM lease",
                        &[
                            model::log::Field::str("uuid", &uuid),
                            model::log::Field::str("error", err.detail()),
                        ],
                    );
                    if clock.now_ms() >= worker.lease_expires_at_ms
                        && let Some(removed) = workers.remove(&key)
                    {
                        start_draining(key, removed, false, draining);
                    }
                }
            }
            continue;
        }

        if let Some(worker) = draining.get_mut(&key) {
            if worker.release_lease && now < worker.lease_expires_at_ms {
                match store
                    .acquire_or_renew_esm_lease(EsmLeaseRequest {
                        namespace: &ns,
                        uuid: &uuid,
                        owner: &config.owner_id,
                        now_ms: now,
                        ttl_ms: lease_ttl_ms,
                    })
                    .await
                {
                    Ok(Some(fresh)) => {
                        let expires_at = now.saturating_add(lease_ttl_ms);
                        worker.lease_expires_at_ms = expires_at;
                        let _ = worker.config_tx.send(WorkerState {
                            record: fresh,
                            lease_expires_at_ms: expires_at,
                        });
                    }
                    Ok(None) => {
                        worker.release_lease = false;
                    }
                    Err(err) => {
                        model::log::warn(
                            COMPONENT,
                            "failed to renew draining ESM lease",
                            &[
                                model::log::Field::str("uuid", &uuid),
                                model::log::Field::str("error", err.detail()),
                            ],
                        );
                        if clock.now_ms() >= worker.lease_expires_at_ms {
                            worker.release_lease = false;
                        }
                    }
                }
            }
            continue;
        }

        if !leased.lease.is_available_for(&config.owner_id, now) {
            continue;
        }
        let acquired = match store
            .acquire_or_renew_esm_lease(EsmLeaseRequest {
                namespace: &ns,
                uuid: &uuid,
                owner: &config.owner_id,
                now_ms: now,
                ttl_ms: lease_ttl_ms,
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

        let expires_at = now.saturating_add(lease_ttl_ms);
        let worker_cancel = root_cancel.child_token();
        let (config_tx, config_rx) = watch::channel(WorkerState {
            record: acquired,
            lease_expires_at_ms: expires_at,
        });
        let handle = tokio::spawn(run_esm_worker(
            Arc::clone(store),
            poller,
            config_rx,
            config.clone(),
            worker_cancel.clone(),
            force_abort.clone(),
            Arc::clone(clock),
        ));
        workers.insert(
            key,
            ActiveWorker {
                namespace: ns,
                uuid,
                cancel: worker_cancel,
                config_tx,
                lease_expires_at_ms: expires_at,
                handle: AbortOnDrop::new(handle),
            },
        );
    }

    // Drain any worker whose ESM is no longer Enabled (disabled or deleted) without blocking reconciliation.
    let stale_keys: Vec<(String, String)> = workers
        .keys()
        .filter(|k| !active_keys.contains(*k))
        .cloned()
        .collect();
    for key in stale_keys {
        if let Some(worker) = workers.remove(&key) {
            start_draining(key, worker, true, draining);
        }
    }
}

async fn list_all_enabled<S: EventSourceMappingStore>(
    store: &Arc<S>,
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
            Some(m) => marker = Some(m),
            None => return Ok(all),
        }
    }
}
