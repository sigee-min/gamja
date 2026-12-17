//! Controller-hosted webhook dispatcher backed by `crates/hooks` and persisted `HOOK_CONFIGS` / `HOOK_DLQ`.

mod progress;
use progress::OutboxProgress;

use crate::{
    consensus::{ConsensusEngine, ProposeError},
    store::{ControllerCommand, ControllerStore, OUTBOX_DISPATCH_BATCH_LIMIT},
};
use contracts::{
    events::{
        CloudEvent, EventSeverity, HookDeliveryRecord, HookDeliveryStatus, HookDlqEntry,
        OutboxEventRecord,
    },
    replication::AuthorityTerm,
};
use gateway_kit::{ShutdownSignal, SupervisedWorker};
use hooks::{HookDispatcherConfig, HookEngine};
use model::{Error, Result};
use parking_lot::Mutex;
use pki::now_ms;
use std::{
    future::Future,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

const HOOKS_UNSYNCED_SENTINEL: u64 = u64::MAX;

/// Thread-safe wrapper synchronizing `crates/hooks::HookEngine` with Raft-persisted hook configs & DLQ.
pub struct ControllerHooks {
    engine: HookEngine,
    last_synced_hooks_rev: AtomicU64,
    sync_lock: Mutex<()>,
}

impl ControllerHooks {
    pub fn new() -> Result<Self> {
        Self::new_with_loopback(false)
    }

    pub fn new_with_loopback(allow_loopback: bool) -> Result<Self> {
        let cfg = HookDispatcherConfig {
            max_retries: 2,
            base_backoff_ms: 25,
            max_backoff_ms: 250,
            request_timeout: Duration::from_secs(3),
            allow_loopback,
            ..HookDispatcherConfig::default()
        };
        let engine = HookEngine::new(cfg)?;
        Ok(Self {
            engine,
            last_synced_hooks_rev: AtomicU64::new(HOOKS_UNSYNCED_SENTINEL),
            sync_lock: Mutex::new(()),
        })
    }

    pub fn sync_from_store(&self, store: &ControllerStore) -> Result<()> {
        let meta = store.raft_meta();
        self.engine
            .seed_seq(meta.hook_dlq_head_seq.saturating_add(1));
        let current_rev = meta.domain_revisions.hooks;
        if current_rev != HOOKS_UNSYNCED_SENTINEL
            && self.last_synced_hooks_rev.load(Ordering::Acquire) == current_rev
        {
            return Ok(());
        }
        self.refresh(store, || store.hook_registrations())
    }

    fn refresh(
        &self,
        store: &ControllerStore,
        mut read: impl FnMut() -> (u64, Vec<Arc<crate::store::HookRegistration>>),
    ) -> Result<()> {
        let _guard = self.sync_lock.lock();
        loop {
            let (revision, stored) = read();
            if revision != HOOKS_UNSYNCED_SENTINEL
                && self.last_synced_hooks_rev.load(Ordering::Acquire) == revision
            {
                return Ok(());
            }
            self.engine
                .install_snapshot(stored.iter().map(|r| (&r.hook, r.incarnation)))?;
            // A delete may have committed while this snapshot was being built.
            // Never mark that image current or let a waiting refresh regress it.
            if store.raft_meta().domain_revisions.hooks == revision {
                self.last_synced_hooks_rev
                    .store(revision, Ordering::Release);
                return Ok(());
            }
        }
    }

    pub async fn test_hook(
        &self,
        consensus: &Arc<ConsensusEngine>,
        hook_id: &str,
        custom_event: Option<CloudEvent>,
    ) -> Result<HookDeliveryRecord> {
        self.sync_from_store(consensus.store())?;
        if self.engine.get_hook(hook_id).is_none() {
            return Err(Error::NotFound);
        }
        let now_ms = now_ms();
        let event = match custom_event {
            Some(evt) => {
                evt.validate()?;
                evt
            }
            None => CloudEvent::new(
                format!("hook-test-{hook_id}-{now_ms}"),
                format!("gamja-controller/{}", consensus.config().node_id),
                "io.gamja.hook.test",
                now_ms,
                hook_id,
                EventSeverity::Info,
                serde_json::json!({
                    "hook_id": hook_id,
                    "test": true,
                }),
            ),
        };
        let report = self.engine.send_test_event(hook_id, &event).await?;
        if report.skipped_circuit_open {
            return Err(Error::ResourceExhausted(
                format!("hook {hook_id} circuit breaker is open").into(),
            ));
        }
        if let Some(dlq_entry) = report.dlq_entry {
            persist_dlq_entry(consensus, dlq_entry)
                .await
                .map_err(after_delivery)?;
        }
        report
            .record
            .ok_or_else(|| Error::OutcomeUnknown("missing delivery record from hook test".into()))
    }

    pub async fn replay_dlq(
        &self,
        consensus: &Arc<ConsensusEngine>,
        entry_id: &str,
    ) -> Result<HookDeliveryRecord> {
        let authority = consensus.require_leader()?;
        let store = consensus.store().clone();
        let id = entry_id.to_owned();
        let persisted = tokio::task::spawn_blocking(move || store.get_hook_dlq(&id))
            .await
            .map_err(Error::backend)??
            .ok_or(Error::NotFound)?;
        consensus.require_leader_term(authority)?;
        self.sync_from_store(consensus.store())?;

        let report = match self.engine.replay_dlq_entry(&persisted).await {
            Ok(report) => report,
            Err(hooks::HookError::CircuitOpen(msg)) => {
                return Err(Error::ResourceExhausted(msg.into()));
            }
            Err(err) => return Err(err.into()),
        };
        let record = report
            .record
            .ok_or_else(|| Error::OutcomeUnknown("missing DLQ replay delivery record".into()))?;

        if let Some(updated) = report.dlq_entry {
            persist_dlq_entry(consensus, updated)
                .await
                .map_err(after_delivery)?;
        } else if record.status == HookDeliveryStatus::Delivered {
            remove_dlq_entry(consensus, entry_id.to_owned())
                .await
                .map_err(after_delivery)?;
        }
        Ok(record)
    }

    pub async fn dispatch_outbox_records<R: std::borrow::Borrow<OutboxEventRecord>>(
        &self,
        consensus: &Arc<ConsensusEngine>,
        authority: AuthorityTerm,
        records: &[R],
        target_hook_id: Option<&str>,
    ) -> Result<()> {
        consensus.require_leader_term(authority)?;
        if records.is_empty() {
            return Ok(());
        }
        self.sync_from_store(consensus.store())?;
        if let Some(hook_id) = target_hook_id
            && self.engine.get_hook(hook_id).is_none()
        {
            return Err(Error::NotFound);
        }
        if target_hook_id.is_none() && !consensus.store().has_enabled_hooks() {
            return Ok(());
        }

        for (idx, rec) in records.iter().enumerate() {
            let rec = rec.borrow();
            if idx > 0 {
                // Earlier records already reached webhooks: a lost term is no
                // longer a clean, replayable refusal.
                consensus
                    .require_leader_term(authority)
                    .map_err(after_delivery)?;
            }
            let progress = OutboxProgress::new(consensus, authority, rec);
            if let Some(hook_id) = target_hook_id {
                let report = self
                    .engine
                    .send_targeted(hook_id, &rec.event, &progress)
                    .await?;
                consensus
                    .require_leader_term(authority)
                    .map_err(after_delivery)?;
                if let Some(entry) = report.dlq_entry {
                    persist_dlq_entry(consensus, entry)
                        .await
                        .map_err(after_delivery)?;
                }
            } else {
                let revision = self.last_synced_hooks_rev.load(Ordering::Acquire);
                progress.admit(rec).await?;
                self.engine
                    .dispatch_outbox(&rec.event, now_ms(), progress)
                    .await?;
                if consensus.store().raft_meta().domain_revisions.hooks != revision {
                    return Err(Error::OutcomeUnknown(
                        "hook registrations changed during dispatch".into(),
                    ));
                }
            }
        }
        Ok(())
    }
}

const OUTBOX_CATCHUP_POLL_INTERVAL: Duration = Duration::from_millis(500);

trait OutboxDispatchDriver {
    fn can_dispatch(&self) -> bool;
    fn current_cursor(&self) -> u64;
    fn list_after(&self, cursor: u64, limit: usize) -> Result<Vec<Arc<OutboxEventRecord>>>;
    fn dispatch_record(
        &self,
        record: Arc<OutboxEventRecord>,
    ) -> impl Future<Output = Result<()>> + Send;
    fn advance_cursor(&self, seq: u64) -> impl Future<Output = Result<()>> + Send;
}

struct ConsensusOutboxDriver {
    consensus: Arc<ConsensusEngine>,
}

impl OutboxDispatchDriver for ConsensusOutboxDriver {
    fn can_dispatch(&self) -> bool {
        self.consensus.is_leader()
            && self.consensus.has_active_quorum()
            && self.consensus.store().has_enabled_hooks()
    }

    fn current_cursor(&self) -> u64 {
        self.consensus.store().outbox_dispatch_cursor()
    }

    fn list_after(&self, cursor: u64, limit: usize) -> Result<Vec<Arc<OutboxEventRecord>>> {
        self.consensus.store().hook_dispatch_batch(cursor, limit)
    }

    async fn dispatch_record(&self, record: Arc<OutboxEventRecord>) -> Result<()> {
        let authority = self.consensus.require_leader()?;
        self.consensus
            .ephemeral()
            .hooks()
            .dispatch_outbox_records(&self.consensus, authority, &[record], None)
            .await
    }

    async fn advance_cursor(&self, seq: u64) -> Result<()> {
        persist_outbox_dispatch_cursor(&self.consensus, seq)
            .await
            .map_err(Into::into)
    }
}

enum BatchDrainOutcome {
    Completed { cursor: u64, full_batch: bool },
    Halted,
}

async fn drain_outbox_batch<D: OutboxDispatchDriver>(
    driver: &D,
    signal: &ShutdownSignal,
    cursor: u64,
    batch: Vec<Arc<OutboxEventRecord>>,
) -> BatchDrainOutcome {
    let full_batch = batch.len() >= OUTBOX_DISPATCH_BATCH_LIMIT;
    let mut last_succeeded_seq: Option<u64> = None;
    let mut halted = false;

    for record in batch {
        if signal.is_stopped() || !driver.can_dispatch() {
            halted = true;
            break;
        }
        let seq = record.seq;
        let dispatch_res = tokio::select! {
            biased;
            _ = signal.wait_shutdown_async() => {
                halted = true;
                break;
            }
            res = driver.dispatch_record(record) => res,
        };
        match dispatch_res {
            Ok(()) => {
                last_succeeded_seq = Some(seq);
            }
            Err(err) => {
                model::log::warn(
                    "gamja-controller",
                    "outbox webhook dispatch failed; preserving cursor for retry",
                    &[
                        model::log::Field::u64("seq", seq),
                        model::log::Field::u64("cursor", last_succeeded_seq.unwrap_or(cursor)),
                        model::log::Field::display("error", &err),
                    ],
                );
                halted = true;
                break;
            }
        }
    }

    let Some(commit_seq) = last_succeeded_seq else {
        return BatchDrainOutcome::Halted;
    };
    if signal.is_stopped() || !driver.can_dispatch() {
        return BatchDrainOutcome::Halted;
    }

    let cursor_res = tokio::select! {
        biased;
        _ = signal.wait_shutdown_async() => return BatchDrainOutcome::Halted,
        res = driver.advance_cursor(commit_seq) => res,
    };
    if let Err(err) = cursor_res {
        model::log::warn(
            "gamja-controller",
            "failed to persist outbox_dispatch_cursor; will retry",
            &[
                model::log::Field::u64("seq", commit_seq),
                model::log::Field::display("error", &err),
            ],
        );
        return BatchDrainOutcome::Halted;
    }

    if halted {
        BatchDrainOutcome::Halted
    } else {
        BatchDrainOutcome::Completed {
            cursor: commit_seq,
            full_batch,
        }
    }
}

async fn drain_outbox_catchup<D: OutboxDispatchDriver>(driver: &D, signal: &ShutdownSignal) {
    if signal.is_stopped() || !driver.can_dispatch() {
        return;
    }
    let mut cursor = driver.current_cursor();
    loop {
        if signal.is_stopped() || !driver.can_dispatch() {
            break;
        }
        let batch = match driver.list_after(cursor, OUTBOX_DISPATCH_BATCH_LIMIT) {
            Ok(records) => records,
            Err(err) => {
                model::log::warn(
                    "gamja-controller",
                    "failed to read outbox events for catch-up dispatch",
                    &[
                        model::log::Field::u64("cursor", cursor),
                        model::log::Field::display("error", &err),
                    ],
                );
                break;
            }
        };
        if batch.is_empty() {
            break;
        }
        match drain_outbox_batch(driver, signal, cursor, batch).await {
            BatchDrainOutcome::Completed {
                cursor: next_cursor,
                full_batch,
            } => {
                cursor = next_cursor;
                if !full_batch {
                    break;
                }
            }
            BatchDrainOutcome::Halted => break,
        }
    }
}

async fn run_outbox_dispatch_loop<D: OutboxDispatchDriver>(
    rx: &mut tokio::sync::broadcast::Receiver<u64>,
    signal: &ShutdownSignal,
    catchup_interval: Duration,
    driver: &D,
) {
    drain_outbox_catchup(driver, signal).await;

    let mut schedule = model::JitterSchedule::new_default(catchup_interval);
    let catchup = tokio::time::sleep(schedule.next_interval());
    tokio::pin!(catchup);

    while !signal.is_stopped() {
        tokio::select! {
            biased;
            _ = signal.wait_shutdown_async() => break,
            recv = rx.recv() => match recv {
                Ok(seq) => {
                    if seq > driver.current_cursor() {
                        drain_outbox_catchup(driver, signal).await;
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                    model::log::warn(
                        "gamja-controller",
                        "outbox broadcast receiver lagged; running durable catch-up drain",
                        &[model::log::Field::u64("skipped", skipped)],
                    );
                    drain_outbox_catchup(driver, signal).await;
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            },
            () = &mut catchup => {
                drain_outbox_catchup(driver, signal).await;
                catchup
                    .as_mut()
                    .reset(tokio::time::Instant::now() + schedule.next_interval());
            }
        }
    }
}

/// Start background leader-only outbox-to-webhook dispatcher worker on the injected Tokio runtime.
pub fn start_outbox_dispatcher(
    consensus: Arc<ConsensusEngine>,
    runtime: tokio::runtime::Handle,
) -> Result<SupervisedWorker> {
    let node_id = consensus.config().node_id.clone();
    let mut rx = consensus.store().subscribe_outbox();
    let driver = ConsensusOutboxDriver { consensus };
    SupervisedWorker::spawn(format!("gamja-ctrl-hooks-{node_id}"), move |signal| {
        runtime.block_on(async move {
            run_outbox_dispatch_loop(&mut rx, &signal, OUTBOX_CATCHUP_POLL_INTERVAL, &driver).await;
        });
        Ok(())
    })
}

/// A webhook was already delivered (or dead-lettered) before its DLQ record
/// was written, so a failure to record it must not read as a clean refusal a
/// client would replay: that would deliver the event a second time.
fn after_delivery(err: ProposeError) -> Error {
    err.after_external_effect().into()
}

async fn persist_outbox_dispatch_cursor(
    consensus: &Arc<ConsensusEngine>,
    seq: u64,
) -> std::result::Result<(), ProposeError> {
    let consensus = consensus.clone();
    tokio::task::spawn_blocking(move || {
        let outcome = consensus.propose(ControllerCommand::SetOutboxDispatchCursor { seq })?;
        let _ = outcome.into_result()?;
        Ok(())
    })
    .await
    .map_err(|_| Error::OutcomeUnknown("outbox cursor persist worker failed".into()))?
}

async fn persist_dlq_entry(
    consensus: &Arc<ConsensusEngine>,
    entry: HookDlqEntry,
) -> std::result::Result<(), ProposeError> {
    let consensus = consensus.clone();
    tokio::task::spawn_blocking(move || {
        let outcome = consensus.propose(ControllerCommand::UpsertHookDlq {
            entry: Box::new(entry),
        })?;
        let _ = outcome.into_result()?;
        Ok(())
    })
    .await
    .map_err(|_| Error::OutcomeUnknown("hook DLQ persist worker failed".into()))?
}

async fn remove_dlq_entry(
    consensus: &Arc<ConsensusEngine>,
    entry_id: String,
) -> std::result::Result<(), ProposeError> {
    let consensus = consensus.clone();
    tokio::task::spawn_blocking(move || {
        let outcome = consensus.propose(ControllerCommand::RemoveHookDlq { entry_id })?;
        let _ = outcome.into_result()?;
        Ok(())
    })
    .await
    .map_err(|_| Error::OutcomeUnknown("hook DLQ remove worker failed".into()))?
}

