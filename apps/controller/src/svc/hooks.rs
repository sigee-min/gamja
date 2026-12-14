//! Controller-hosted webhook dispatcher backed by `crates/hooks` and persisted `HOOK_CONFIGS` / `HOOK_DLQ`.

mod progress;
#[cfg(test)]
mod recovery;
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A DLQ record that cannot be written after the webhook was delivered must
    /// surface as an unknown outcome, never as a refusal the client replays.
    #[test]
    fn dlq_bookkeeping_failure_after_delivery_is_not_replayable() {
        use contracts::{controller::LeaderRedirect, replication::AuthorityTerm};
        for refusal in [
            ProposeError::NotLeader(LeaderRedirect {
                term: AuthorityTerm(2),
                leader_id: None,
                leader_addr: None,
                message: "controller quorum unavailable: no active leader".into(),
            }),
            ProposeError::NoQuorum("controller quorum unavailable".into()),
            ProposeError::Other(Error::ResourceExhausted("busy".into())),
        ] {
            let error = after_delivery(refusal);
            assert!(matches!(error, Error::OutcomeUnknown(_)), "{error:?}");
            let resp = crate::api::error_response(error);
            let decoded = transport::http_json::decode_domain_error(resp.status, &resp.body);
            assert!(matches!(decoded, Error::OutcomeUnknown(_)));
        }
    }

    pub(super) fn make_test_outbox_event(seq: u64) -> OutboxEventRecord {
        let event = CloudEvent::new(
            format!("evt-{seq}"),
            "ctrl",
            "io.gamja.test",
            seq,
            "subj",
            EventSeverity::Info,
            serde_json::json!({ "seq": seq }),
        );
        OutboxEventRecord {
            seq,
            created_at_ms: seq,
            event,
        }
    }

    struct HangingDriver {
        records: Vec<Arc<OutboxEventRecord>>,
        entered_tx: parking_lot::Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    }

    impl OutboxDispatchDriver for HangingDriver {
        fn can_dispatch(&self) -> bool {
            true
        }

        fn current_cursor(&self) -> u64 {
            0
        }

        fn list_after(&self, cursor: u64, limit: usize) -> Result<Vec<Arc<OutboxEventRecord>>> {
            Ok(self
                .records
                .iter()
                .filter(|r| r.seq > cursor)
                .take(limit)
                .cloned()
                .collect())
        }

        async fn dispatch_record(&self, _record: Arc<OutboxEventRecord>) -> Result<()> {
            if let Some(tx) = self.entered_tx.lock().take() {
                let _ = tx.send(());
            }
            std::future::pending::<Result<()>>().await
        }

        async fn advance_cursor(&self, _seq: u64) -> Result<()> {
            Ok(())
        }
    }

    struct StoreBackedDriver {
        store: Arc<ControllerStore>,
        term: contracts::replication::AuthorityTerm,
        leader: std::sync::atomic::AtomicBool,
        fail_on_seq: parking_lot::Mutex<Option<u64>>,
        dispatched: parking_lot::Mutex<Vec<u64>>,
        cursor_commits: std::sync::atomic::AtomicUsize,
        notify: tokio::sync::Notify,
    }

    impl StoreBackedDriver {
        fn new(store: Arc<ControllerStore>, leader: bool) -> Self {
            Self {
                store,
                term: contracts::replication::AuthorityTerm(1),
                leader: std::sync::atomic::AtomicBool::new(leader),
                fail_on_seq: parking_lot::Mutex::new(None),
                dispatched: parking_lot::Mutex::new(Vec::new()),
                cursor_commits: std::sync::atomic::AtomicUsize::new(0),
                notify: tokio::sync::Notify::new(),
            }
        }

        fn set_leader(&self, is_leader: bool) {
            self.leader
                .store(is_leader, std::sync::atomic::Ordering::Release);
        }

        fn dispatched_seqs(&self) -> Vec<u64> {
            self.dispatched.lock().clone()
        }

        fn cursor_commit_count(&self) -> usize {
            self.cursor_commits
                .load(std::sync::atomic::Ordering::Acquire)
        }
    }

    impl OutboxDispatchDriver for StoreBackedDriver {
        fn can_dispatch(&self) -> bool {
            self.leader.load(std::sync::atomic::Ordering::Acquire)
        }

        fn current_cursor(&self) -> u64 {
            self.store.outbox_dispatch_cursor()
        }

        fn list_after(&self, cursor: u64, limit: usize) -> Result<Vec<Arc<OutboxEventRecord>>> {
            self.store.hook_dispatch_batch(cursor, limit)
        }

        async fn dispatch_record(&self, record: Arc<OutboxEventRecord>) -> Result<()> {
            if self.fail_on_seq.lock().as_ref() == Some(&record.seq) {
                return Err(Error::OutcomeUnknown(
                    "injected persist_dlq_entry failure".into(),
                ));
            }
            if !self.store.hook_record_pinned(record.seq) {
                commit_store_cmd(
                    &self.store,
                    &ControllerCommand::PinHookBatch { first: record.seq },
                );
            }
            self.dispatched.lock().push(record.seq);
            Ok(())
        }

        async fn advance_cursor(&self, seq: u64) -> Result<()> {
            self.cursor_commits
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            let batch = self.store.stage_leader_batch(
                self.term,
                &ControllerCommand::SetOutboxDispatchCursor { seq },
            )?;
            let _ = self.store.apply_committed_up_to(batch.last_order())?;
            self.notify.notify_waiters();
            Ok(())
        }
    }

    pub(super) fn commit_store_cmd(store: &ControllerStore, cmd: &ControllerCommand) {
        let batch = store
            .stage_leader_batch(contracts::replication::AuthorityTerm(1), cmd)
            .unwrap();
        let outcomes = store.apply_committed_up_to(batch.last_order()).unwrap();
        assert!(matches!(
            outcomes[0].1,
            crate::store::ApplyOutcome::Ok { .. } | crate::store::ApplyOutcome::HookUpserted { .. }
        ));
    }

    #[tokio::test]
    async fn outbox_dispatch_loop_exits_immediately_on_shutdown_and_cancels_inflight() {
        // 1. Idle receiver exits immediately on ShutdownSignal without timeout polling.
        let (_tx, mut rx) = tokio::sync::broadcast::channel::<u64>(4);
        let signal = ShutdownSignal::new();
        let signal_task = signal.clone();
        let idle_driver = HangingDriver {
            records: Vec::new(),
            entered_tx: parking_lot::Mutex::new(None),
        };
        let task = tokio::spawn(async move {
            run_outbox_dispatch_loop(&mut rx, &signal_task, Duration::from_secs(60), &idle_driver)
                .await;
        });
        tokio::task::yield_now().await;
        let t0 = std::time::Instant::now();
        signal.notify_shutdown();
        task.await.unwrap();
        assert!(t0.elapsed() < Duration::from_millis(100));

        // 2. Slow in-flight webhook dispatch is cancelled promptly when shutdown arrives.
        let (tx2, mut rx2) = tokio::sync::broadcast::channel::<u64>(4);
        let signal2 = ShutdownSignal::new();
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let rec = make_test_outbox_event(1);
        let hang_driver = HangingDriver {
            records: vec![Arc::new(rec.clone())],
            entered_tx: parking_lot::Mutex::new(Some(entered_tx)),
        };
        let signal2_task = signal2.clone();
        let task2 = tokio::spawn(async move {
            run_outbox_dispatch_loop(
                &mut rx2,
                &signal2_task,
                Duration::from_secs(60),
                &hang_driver,
            )
            .await;
        });
        let _ = tx2.send(rec.seq);
        entered_rx.await.unwrap();
        let t1 = std::time::Instant::now();
        signal2.notify_shutdown();
        task2.await.unwrap();
        assert!(t1.elapsed() < Duration::from_millis(100));
    }

    #[tokio::test]
    async fn outbox_dispatcher_catches_up_after_broadcast_lag_without_dropping_events() {
        let dir = tempfile::tempdir().unwrap();
        let gid = contracts::replication::ReplicaGroupId([1; 16]);
        let rid = contracts::replication::ReplicaId([2; 16]);
        let store = Arc::new(ControllerStore::open(dir.path(), gid, rid).unwrap());
        let (lag_tx, mut lag_rx) = tokio::sync::broadcast::channel::<u64>(2);

        let mut published = store.subscribe_outbox();
        // Commit 8 outbox events and overflow the capacity-2 broadcast channel so `lag_rx` sees `Lagged`.
        for i in 1..=8u64 {
            let rec = make_test_outbox_event(i);
            commit_store_cmd(
                &store,
                &ControllerCommand::RecordOutboxEvent {
                    event: Box::new(rec.event.clone()),
                    created_at_ms: i,
                },
            );
            assert_eq!(published.try_recv().unwrap(), i);
            let _ = lag_tx.send(rec.seq);
        }

        // Start as non-leader so initial catch-up does not run yet; force `RecvError::Lagged` path.
        let driver = Arc::new(StoreBackedDriver::new(Arc::clone(&store), false));
        let signal = ShutdownSignal::new();
        let signal_task = signal.clone();
        let driver_task = Arc::clone(&driver);
        let task = tokio::spawn(async move {
            run_outbox_dispatch_loop(
                &mut lag_rx,
                &signal_task,
                Duration::from_secs(60),
                driver_task.as_ref(),
            )
            .await;
        });

        // Promote to leader and push one more event while `lag_rx` is lagged.
        driver.set_leader(true);
        let rec9 = make_test_outbox_event(9);
        commit_store_cmd(
            &store,
            &ControllerCommand::RecordOutboxEvent {
                event: Box::new(rec9.event.clone()),
                created_at_ms: 9,
            },
        );
        let _ = lag_tx.send(rec9.seq);

        tokio::time::timeout(Duration::from_secs(2), async {
            while store.outbox_dispatch_cursor() < 9 {
                driver.notify.notified().await;
            }
        })
        .await
        .unwrap();

        signal.notify_shutdown();
        task.await.unwrap();

        assert_eq!(driver.dispatched_seqs(), vec![1, 2, 3, 4, 5, 6, 7, 8, 9]);
        assert_eq!(store.outbox_dispatch_cursor(), 9);
    }

    #[tokio::test]
    async fn outbox_dispatcher_resumes_from_persisted_cursor_after_failover_and_restart() {
        let dir = tempfile::tempdir().unwrap();
        let gid = contracts::replication::ReplicaGroupId([3; 16]);
        let rid = contracts::replication::ReplicaId([4; 16]);

        {
            let store = Arc::new(ControllerStore::open(dir.path(), gid, rid).unwrap());
            for i in 1..=5u64 {
                let rec = make_test_outbox_event(i);
                commit_store_cmd(
                    &store,
                    &ControllerCommand::RecordOutboxEvent {
                        event: Box::new(rec.event),
                        created_at_ms: i,
                    },
                );
            }

            // Inject a dispatch / DLQ persistence failure on seq=3: cursor must stop at 2.
            let driver = StoreBackedDriver::new(Arc::clone(&store), true);
            *driver.fail_on_seq.lock() = Some(3);
            let signal = ShutdownSignal::new();
            drain_outbox_catchup(&driver, &signal).await;
            assert_eq!(driver.dispatched_seqs(), vec![1, 2]);
            assert_eq!(store.outbox_dispatch_cursor(), 2);

            // Monotonicity check: lower cursor proposal must never move cursor backward.
            commit_store_cmd(
                &store,
                &ControllerCommand::SetOutboxDispatchCursor { seq: 1 },
            );
            assert_eq!(store.outbox_dispatch_cursor(), 2);
        }

        // Reopen store from disk (restart / new leader failover) and verify cursor persisted at 2.
        let reopened = Arc::new(ControllerStore::open(dir.path(), gid, rid).unwrap());
        assert_eq!(reopened.outbox_dispatch_cursor(), 2);

        let mut rx = reopened.subscribe_outbox();
        let driver = Arc::new(StoreBackedDriver::new(Arc::clone(&reopened), false));
        let signal = ShutdownSignal::new();
        let signal_task = signal.clone();
        let driver_task = Arc::clone(&driver);
        let task = tokio::spawn(async move {
            run_outbox_dispatch_loop(
                &mut rx,
                &signal_task,
                Duration::from_millis(15),
                driver_task.as_ref(),
            )
            .await;
        });

        // While follower, zero events are dispatched.
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(driver.dispatched_seqs().is_empty());
        assert_eq!(reopened.outbox_dispatch_cursor(), 2);

        // Simulate leader transition: periodic catch-up drains 3..=5 without replaying 1..=2.
        driver.set_leader(true);
        tokio::time::timeout(Duration::from_secs(2), async {
            while reopened.outbox_dispatch_cursor() < 5 {
                driver.notify.notified().await;
            }
        })
        .await
        .unwrap();

        signal.notify_shutdown();
        task.await.unwrap();

        assert_eq!(driver.dispatched_seqs(), vec![3, 4, 5]);
        assert_eq!(reopened.outbox_dispatch_cursor(), 5);
    }

    #[test]
    fn sync_from_store_skips_when_hooks_revision_unchanged_and_resyncs_on_bump() {
        use crate::audit::AuditInput;
        use contracts::{
            controller::PeerRole,
            events::{HookEventFilter, HookTargetPreset, HookUpsertRequest},
        };

        let dir = tempfile::tempdir().unwrap();
        let gid = contracts::replication::ReplicaGroupId([5; 16]);
        let rid = contracts::replication::ReplicaId([6; 16]);
        let store = ControllerStore::open(dir.path(), gid, rid).unwrap();
        store.set_allow_loopback_hooks(true);
        let hooks = ControllerHooks::new_with_loopback(true).unwrap();

        let audit = || AuditInput {
            timestamp_ms: 100,
            actor: "test".into(),
            actor_role: PeerRole::CliAdmin,
            action: "hook_upsert".into(),
            target: "hook-a".into(),
            confirmation_digest: None,
            outcome: "ok".into(),
            detail: "test".into(),
        };

        // Initial upsert bumps hooks revision to 1 and sync loads hook-a into engine.
        commit_store_cmd(
            &store,
            &ControllerCommand::UpsertHook {
                hook: Box::new(HookUpsertRequest {
                    id: "hook-a".into(),
                    name: "Hook A".into(),
                    url: "http://127.0.0.1:9999/hook".into(),
                    preset: HookTargetPreset::Webhook,
                    secret: None,
                    dedup_window_secs: 0,
                    filter: HookEventFilter::default(),
                    enabled: true,
                }),
                audit: Box::new(audit()),
            },
        );
        assert_eq!(store.raft_meta().domain_revisions.hooks, 1);
        hooks.sync_from_store(&store).unwrap();
        assert_eq!(hooks.engine.list_hooks().len(), 1);

        // Remove hook-a directly from in-memory engine to detect whether sync_from_store re-reads store.
        hooks.engine.remove_hook("hook-a").unwrap();
        assert!(hooks.engine.list_hooks().is_empty());

        // Commit an unrelated outbox event: global revision advances, hooks revision stays 1.
        let prev_global = store.raft_meta().revision;
        let evt = make_test_outbox_event(1);
        commit_store_cmd(
            &store,
            &ControllerCommand::RecordOutboxEvent {
                event: Box::new(evt.event),
                created_at_ms: 101,
            },
        );
        assert!(store.raft_meta().revision > prev_global);
        assert_eq!(store.raft_meta().domain_revisions.hooks, 1);

        // sync_from_store MUST take O(1) fast path and skip store scan (engine remains empty).
        hooks.sync_from_store(&store).unwrap();
        assert!(hooks.engine.list_hooks().is_empty());

        // Bump hooks revision via another hook upsert -> sync_from_store MUST re-sync from store.
        commit_store_cmd(
            &store,
            &ControllerCommand::UpsertHook {
                hook: Box::new(HookUpsertRequest {
                    id: "hook-a".into(),
                    name: "Hook A v2".into(),
                    url: "http://127.0.0.1:9999/hook".into(),
                    preset: HookTargetPreset::Webhook,
                    secret: None,
                    dedup_window_secs: 0,
                    filter: HookEventFilter::default(),
                    enabled: true,
                }),
                audit: Box::new(audit()),
            },
        );
        assert_eq!(store.raft_meta().domain_revisions.hooks, 2);
        hooks.sync_from_store(&store).unwrap();
        assert_eq!(hooks.engine.list_hooks().len(), 1);
        assert_eq!(hooks.engine.list_hooks()[0].name, "Hook A v2");
    }

    #[tokio::test]
    async fn drain_outbox_batch_commits_cursor_once_per_batch_and_stops_before_failure() {
        let dir = tempfile::tempdir().unwrap();
        let gid = contracts::replication::ReplicaGroupId([7; 16]);
        let rid = contracts::replication::ReplicaId([8; 16]);
        let store = Arc::new(ControllerStore::open(dir.path(), gid, rid).unwrap());
        for i in 1..=10u64 {
            let rec = make_test_outbox_event(i);
            commit_store_cmd(
                &store,
                &ControllerCommand::RecordOutboxEvent {
                    event: Box::new(rec.event),
                    created_at_ms: i,
                },
            );
        }

        // 1. All 10 events succeed -> cursor persisted ONCE for the entire batch (not 10 times).
        let driver = StoreBackedDriver::new(Arc::clone(&store), true);
        let signal = ShutdownSignal::new();
        drain_outbox_catchup(&driver, &signal).await;
        assert_eq!(driver.dispatched_seqs(), (1..=10).collect::<Vec<_>>());
        assert_eq!(store.outbox_dispatch_cursor(), 10);
        assert_eq!(driver.cursor_commit_count(), 1);

        // 2. Append 5 more events (11..=15) and inject failure on seq=13 -> dispatches [11, 12],
        //    stops immediately before 14 & 15, and commits cursor ONCE at 12.
        for i in 11..=15u64 {
            let rec = make_test_outbox_event(i);
            commit_store_cmd(
                &store,
                &ControllerCommand::RecordOutboxEvent {
                    event: Box::new(rec.event),
                    created_at_ms: i,
                },
            );
        }
        let driver2 = StoreBackedDriver::new(Arc::clone(&store), true);
        *driver2.fail_on_seq.lock() = Some(13);
        drain_outbox_catchup(&driver2, &signal).await;
        assert_eq!(driver2.dispatched_seqs(), vec![11, 12]);
        assert_eq!(store.outbox_dispatch_cursor(), 12);
        assert_eq!(driver2.cursor_commit_count(), 1);
    }

    #[tokio::test]
    #[allow(clippy::disallowed_methods)]
    async fn a30_hook_dlq_ids_survive_restart_without_collision_or_overwrite() {
        use crate::audit::AuditInput;
        use contracts::{
            controller::PeerRole,
            events::{HookEventFilter, HookTargetPreset, HookUpsertRequest},
        };
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let _ = s.read(&mut [0u8; 1024]).await;
                    let _ = s
                        .write_all(b"HTTP/1.1 500 Err\r\nContent-Length: 3\r\nConnection: close\r\n\r\nerr")
                        .await;
                });
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let gid = contracts::replication::ReplicaGroupId([19; 16]);
        let rid = contracts::replication::ReplicaId([20; 16]);
        let store = Arc::new(ControllerStore::open(dir.path(), gid, rid).unwrap());
        store.set_allow_loopback_hooks(true);

        commit_store_cmd(
            &store,
            &ControllerCommand::UpsertHook {
                hook: Box::new(HookUpsertRequest {
                    id: "dlq-persist".into(),
                    name: "DLQ Persist".into(),
                    url: format!("http://{addr}/fail"),
                    preset: HookTargetPreset::Webhook,
                    secret: None,
                    dedup_window_secs: 0,
                    filter: HookEventFilter::default(),
                    enabled: true,
                }),
                audit: Box::new(AuditInput {
                    timestamp_ms: 100,
                    actor: "test".into(),
                    actor_role: PeerRole::CliAdmin,
                    action: "hook_upsert".into(),
                    target: "dlq-persist".into(),
                    confirmation_digest: None,
                    outcome: "ok".into(),
                    detail: "test".into(),
                }),
            },
        );

        let hooks1 = ControllerHooks::new_with_loopback(true).unwrap();
        hooks1.sync_from_store(&store).unwrap();
        let r1 = hooks1
            .engine
            .send_test_event("dlq-persist", &make_test_outbox_event(1).event)
            .await
            .unwrap();
        let e1 = r1.dlq_entry.unwrap();
        commit_store_cmd(
            &store,
            &ControllerCommand::UpsertHookDlq {
                entry: Box::new(e1.clone()),
            },
        );
        assert_eq!(store.raft_meta().hook_dlq_head_seq, 1);

        // Simulate controller restart: reopen store from disk and build fresh ControllerHooks.
        drop(hooks1);
        drop(store);
        let reopened = Arc::new(ControllerStore::open(dir.path(), gid, rid).unwrap());
        reopened.set_allow_loopback_hooks(true);
        assert_eq!(reopened.raft_meta().hook_dlq_head_seq, 1);

        let hooks2 = ControllerHooks::new_with_loopback(true).unwrap();
        hooks2.sync_from_store(&reopened).unwrap();
        let r2 = hooks2
            .engine
            .send_test_event("dlq-persist", &make_test_outbox_event(2).event)
            .await
            .unwrap();
        let e2 = r2.dlq_entry.unwrap();
        assert_ne!(e1.entry_id, e2.entry_id);
        commit_store_cmd(
            &reopened,
            &ControllerCommand::UpsertHookDlq {
                entry: Box::new(e2.clone()),
            },
        );
        assert_eq!(reopened.raft_meta().hook_dlq_head_seq, 2);
        let all_dlq = reopened.test_dlq_payloads().unwrap();
        assert_eq!(all_dlq.len(), 2);
        assert!(all_dlq.iter().any(|e| e.entry_id == e1.entry_id));
        assert!(all_dlq.iter().any(|e| e.entry_id == e2.entry_id));
        srv.abort();
    }

    #[tokio::test]
    #[allow(clippy::disallowed_methods)]
    async fn a61_controller_hooks_uses_raft_hook_dlq_as_sole_authority() {
        use contracts::events::{HookEventFilter, HookTargetPreset, HookUpsertRequest};
        use tempfile::tempdir;
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
        };
        use zeroize::Zeroizing;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let statuses = Arc::new(Mutex::new(std::collections::VecDeque::from([
            503u16, 503, 503, 500, 500, 500, 200,
        ])));
        let statuses_c = Arc::clone(&statuses);
        let srv = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let code = statuses_c.lock().pop_front().unwrap_or(200);
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = stream.read(&mut buf).await;
                    let resp = format!(
                        "HTTP/1.1 {code} OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        let dir = tempdir().unwrap();
        let gid = contracts::replication::ReplicaGroupId([82; 16]);
        let rid = contracts::replication::ReplicaId([1; 16]);
        let store = Arc::new(ControllerStore::open(dir.path(), gid, rid).unwrap());
        store.set_allow_loopback_hooks(true);
        let cfg = crate::config::ControllerConfig {
            cluster_id: "a61-dlq-test".into(),
            group_id: gid,
            replica_id: rid,
            node_id: "ctrl-1".into(),
            bind: "127.0.0.1:7443".parse().unwrap(),
            advertise_addr: "https://127.0.0.1:7443".into(),
            metrics_bind: None,
            state_dir: dir.path().to_path_buf(),
            peers: vec![],
            cert_dns_names: vec![],
            cert_ip_addrs: vec![],
            heartbeat_interval_ms: 500,
            election_timeout_min_ms: 1500,
            election_timeout_max_ms: 3000,
            failover_grace_ms: 5000,
            failover_check_interval_ms: 1000,
            state_capacity_bytes: 16 * 1024 * 1024,
            allow_loopback_hooks: true,
        };
        let consensus = Arc::new(
            ConsensusEngine::new(cfg, store.clone(), vec![], vec![], Zeroizing::new(vec![]))
                .unwrap(),
        );
        consensus
            .propose(ControllerCommand::UpsertHook {
                hook: Box::new(HookUpsertRequest {
                    id: "dlq-sole".into(),
                    name: "DLQ Sole".into(),
                    preset: HookTargetPreset::Webhook,
                    url: format!("http://{addr}/hook"),
                    secret: None,
                    dedup_window_secs: 0,
                    filter: HookEventFilter::default(),
                    enabled: true,
                }),
                audit: Box::new(crate::audit::AuditInput {
                    timestamp_ms: 100,
                    actor: "test".into(),
                    actor_role: contracts::controller::PeerRole::CliAdmin,
                    action: "hook_upsert".into(),
                    target: "dlq-sole".into(),
                    confirmation_digest: None,
                    outcome: "ok".into(),
                    detail: "test".into(),
                }),
            })
            .unwrap()
            .into_result()
            .unwrap();

        // 1. Failing test_hook persists failed delivery exclusively to Raft HOOK_DLQ.
        let hooks_a = ControllerHooks::new_with_loopback(true).unwrap();
        let rec1 = hooks_a
            .test_hook(
                &consensus,
                "dlq-sole",
                Some(make_test_outbox_event(1).event),
            )
            .await
            .unwrap();
        assert_eq!(rec1.status, HookDeliveryStatus::DeadLetter);
        let dlq_entries = store.test_dlq_payloads().unwrap();
        assert_eq!(dlq_entries.len(), 1);
        let entry_id = dlq_entries[0].entry_id.clone();
        assert_eq!(dlq_entries[0].attempts, 3);

        // 2. A fresh stateless ControllerHooks/HookEngine replays solely from Raft HOOK_DLQ:
        //    first failure preserves entry_id and increments attempts in Raft HOOK_DLQ.
        let hooks_b = ControllerHooks::new_with_loopback(true).unwrap();
        let rec2 = hooks_b.replay_dlq(&consensus, &entry_id).await.unwrap();
        assert_eq!(rec2.status, HookDeliveryStatus::DeadLetter);
        let updated = store.get_hook_dlq(&entry_id).unwrap().unwrap();
        assert_eq!(updated.entry_id, entry_id);
        assert_eq!(updated.attempts, 6);

        // 3. Successful replay removes the entry from Raft HOOK_DLQ.
        let rec3 = hooks_b.replay_dlq(&consensus, &entry_id).await.unwrap();
        assert_eq!(rec3.status, HookDeliveryStatus::Delivered);
        assert!(store.test_dlq_payloads().unwrap().is_empty());

        consensus.shutdown();
        srv.abort();
    }
}
