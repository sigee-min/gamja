#![forbid(unsafe_code)]
//! Shared broadcast pub-sub hub (`OutboxSseHub`) for `/console/api/events/stream`.
//!
//! Replaces per-tab blocking Controller polling loops (`O(clients)` RPC storm) with a
//! single on-demand shared poller (`O(1)` Controller load) backed by `tokio::sync::broadcast`
//! and a bounded `model::BoundedRing` replay window.
//!
//! If bounded reconnect catch-up skips records, an `event: resync` frame precedes
//! the first record after each gap. Its JSON payload gives the cursor before the
//! gap (`after_seq`) and the next event's ID (`resume_seq`). The frame has no
//! SSE ID of its own, so only an outbox record advances the client's cursor.

use super::{codec::RouterBoxBody as BoxBody, sse};
use crate::ops_proxy::ports::OpsEventsBackend;
use bytes::Bytes;
use contracts::events::OutboxEventRecord;
use http::Response;
use http_body_util::Full;
use model::{BoundedRing, JitterSchedule, Result};
use parking_lot::Mutex;
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::sync::{Notify, broadcast, watch};

const BROADCAST_CAPACITY: usize = 256;
const REPLAY_CAPACITY: usize = 128;
const POLL_BATCH_LIMIT: usize = 64;
const CLIENT_FRAME_CHANNEL_CAP: usize = 32;
const DEFAULT_POLL_INTERVAL: Duration = Duration::from_millis(500);
const DEFAULT_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);

/// Shared broadcast pub-sub hub for Console outbox Server-Sent Events.
pub(super) struct OutboxSseHub {
    ops: Arc<dyn OpsEventsBackend>,
    tx: broadcast::Sender<Arc<OutboxEventRecord>>,
    replay: Mutex<BoundedRing<Arc<OutboxEventRecord>>>,
    high_water_seq: AtomicU64,
    replay_evicted: AtomicBool,
    active_subscribers: Arc<AtomicUsize>,
    poller_running: AtomicBool,
    idle_notify: Arc<Notify>,
    stopping: watch::Receiver<bool>,
    poll_interval: Duration,
    keepalive_interval: Duration,
}

impl OutboxSseHub {
    pub(super) fn new(ops: Arc<dyn OpsEventsBackend>, stopping: watch::Receiver<bool>) -> Self {
        Self::with_intervals(
            ops,
            stopping,
            DEFAULT_POLL_INTERVAL,
            DEFAULT_KEEPALIVE_INTERVAL,
        )
    }

    fn with_intervals(
        ops: Arc<dyn OpsEventsBackend>,
        stopping: watch::Receiver<bool>,
        poll_interval: Duration,
        keepalive_interval: Duration,
    ) -> Self {
        let (tx, _rx) = broadcast::channel(BROADCAST_CAPACITY);
        Self {
            ops,
            tx,
            replay: Mutex::new(BoundedRing::with_preallocated(REPLAY_CAPACITY)),
            high_water_seq: AtomicU64::new(0),
            replay_evicted: AtomicBool::new(false),
            active_subscribers: Arc::default(),
            poller_running: AtomicBool::new(false),
            idle_notify: Arc::default(),
            stopping,
            poll_interval,
            keepalive_interval,
        }
    }

    /// Snapshot mode (`?once=1`): returns one immediate bounded batch and closes cleanly
    /// without starting the background poller.
    pub(super) async fn snapshot_once(&self, since_seq: u64) -> Result<Response<BoxBody>> {
        let records = fetch_outbox_batch(&self.ops, since_seq, POLL_BATCH_LIMIT).await;
        let mut payload = Vec::new();
        for frame in records.iter().filter_map(format_sse_record) {
            payload.extend_from_slice(&frame);
        }
        if payload.is_empty() {
            payload.extend_from_slice(&sse::CONNECTED);
        }
        Ok(sse::response(BoxBody::new(Full::new(Bytes::from(payload)))))
    }

    /// Long-lived SSE subscription backed by the single shared on-demand poller.
    pub(super) fn subscribe(self: &Arc<Self>, since_seq: u64) -> Result<Response<BoxBody>> {
        let (frames, response) = sse::subscribe(
            self.active_subscribers.clone(),
            Some(self.idle_notify.clone()),
            CLIENT_FRAME_CHANNEL_CAP,
            self.stopping.clone(),
        )?;
        // Subscribe to broadcast BEFORE reading the replay buffer to eliminate any gap
        // between replayed history and live pushed events.
        let rx = self.tx.subscribe();
        self.ensure_poller_running();
        let (needs_initial_catchup, replayed) = self.snapshot_replay(since_seq);

        let forwarder = SubscriberForwarder {
            hub: Arc::clone(self),
            rx,
            frames,
            since_seq,
            needs_initial_catchup,
            replayed,
        };
        tokio::spawn(forwarder.run());

        Ok(response)
    }

    fn snapshot_replay(&self, since_seq: u64) -> (bool, Vec<Arc<OutboxEventRecord>>) {
        let ring = self.replay.lock();
        let oldest_seq = ring.front().map(|rec| rec.seq);
        let evicted = self.replay_evicted.load(Ordering::Acquire);
        let needs_catchup =
            evicted && oldest_seq.is_some_and(|oldest| since_seq.saturating_add(1) < oldest);
        let replayed = ring
            .iter()
            .filter(|rec| rec.seq > since_seq)
            .cloned()
            .collect();
        (needs_catchup, replayed)
    }

    fn ensure_poller_running(self: &Arc<Self>) {
        if *self.stopping.borrow() {
            return;
        }
        if self
            .poller_running
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return;
        }
        let hub = Arc::clone(self);
        tokio::spawn(async move {
            hub.run_poller_loop().await;
        });
    }

    async fn run_poller_loop(self: Arc<Self>) {
        let mut guard = PollerGuard::new(Arc::clone(&self));
        let mut stopping = self.stopping.clone();
        let mut schedule = JitterSchedule::new_default(self.poll_interval);

        loop {
            if *stopping.borrow() {
                return;
            }
            if self.active_subscribers.load(Ordering::SeqCst) == 0 {
                // Race-free exit handshake: clear `poller_running` with SeqCst before
                // re-checking `active_subscribers` so a concurrently arriving subscriber
                // either observes `poller_running == false` and spawns a poller, or we
                // observe `active_subscribers > 0` and reclaim poller ownership here.
                guard.disarm();
                self.poller_running.store(false, Ordering::SeqCst);
                if self.active_subscribers.load(Ordering::SeqCst) > 0
                    && !*stopping.borrow()
                    && self
                        .poller_running
                        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                        .is_ok()
                {
                    guard.arm();
                    continue;
                }
                return;
            }

            let cursor = self.high_water_seq.load(Ordering::Acquire);
            let records = fetch_outbox_batch(&self.ops, cursor, POLL_BATCH_LIMIT).await;
            self.publish_records(records);

            if *stopping.borrow() || self.active_subscribers.load(Ordering::SeqCst) == 0 {
                continue;
            }

            self.wait_next_poll_tick(schedule.next_interval(), &mut stopping)
                .await;
        }
    }

    fn publish_records(&self, records: Vec<OutboxEventRecord>) {
        if records.is_empty() {
            return;
        }
        let mut published = Vec::with_capacity(records.len());
        {
            let mut ring = self.replay.lock();
            let mut high_water = self.high_water_seq.load(Ordering::Relaxed);
            for rec in records {
                if rec.seq <= high_water {
                    continue;
                }
                high_water = rec.seq;
                let arc = Arc::new(rec);
                if ring.push_back(Arc::clone(&arc)).is_some() {
                    self.replay_evicted.store(true, Ordering::Release);
                }
                published.push(arc);
            }
            self.high_water_seq.store(high_water, Ordering::Release);
        }
        for arc in published {
            let _ = self.tx.send(arc);
        }
    }

    async fn wait_next_poll_tick(&self, wait: Duration, stopping: &mut watch::Receiver<bool>) {
        let sleep = tokio::time::sleep(wait);
        tokio::pin!(sleep);
        loop {
            tokio::select! {
                biased;
                _ = stopping.changed() => break,
                _ = self.idle_notify.notified() => {
                    if self.active_subscribers.load(Ordering::SeqCst) == 0 {
                        break;
                    }
                }
                _ = &mut sleep => break,
            }
        }
    }
}

struct PollerGuard {
    hub: Arc<OutboxSseHub>,
    armed: bool,
}

impl PollerGuard {
    fn new(hub: Arc<OutboxSseHub>) -> Self {
        Self { hub, armed: true }
    }

    fn arm(&mut self) {
        self.armed = true;
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for PollerGuard {
    fn drop(&mut self) {
        if self.armed {
            self.hub.poller_running.store(false, Ordering::SeqCst);
        }
    }
}

struct SubscriberForwarder {
    hub: Arc<OutboxSseHub>,
    rx: broadcast::Receiver<Arc<OutboxEventRecord>>,
    frames: sse::Frames,
    since_seq: u64,
    needs_initial_catchup: bool,
    replayed: Vec<Arc<OutboxEventRecord>>,
}

impl SubscriberForwarder {
    async fn run(mut self) {
        if !self.frames.send(sse::CONNECTED).await {
            return;
        }

        let mut cursor = self.since_seq;
        let catchup = if self.needs_initial_catchup {
            fetch_outbox_batch(&self.hub.ops, cursor, POLL_BATCH_LIMIT).await
        } else {
            Vec::new()
        };
        let replayed = std::mem::take(&mut self.replayed);
        for rec in catchup.iter().chain(replayed.iter().map(Arc::as_ref)) {
            if self.needs_initial_catchup && rec.seq > cursor.saturating_add(1) {
                let frame = Bytes::from(format!(
                    "event: resync\ndata: {{\"after_seq\":{cursor},\"resume_seq\":{}}}\n\n",
                    rec.seq
                ));
                if !self.frames.send(frame).await {
                    return;
                }
            }
            if !self.emit_if_newer(&mut cursor, rec).await {
                return;
            }
        }

        let mut keepalive = tokio::time::interval(self.hub.keepalive_interval);
        keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        keepalive.tick().await;

        loop {
            tokio::select! {
                biased;
                _ = self.frames.closed() => break,
                recv = self.rx.recv() => match recv {
                    Ok(rec) => {
                        if !self.emit_if_newer(&mut cursor, &rec).await {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        let missed = fetch_outbox_batch(&self.hub.ops, cursor, POLL_BATCH_LIMIT).await;
                        for rec in &missed {
                            if !self.emit_if_newer(&mut cursor, rec).await {
                                return;
                            }
                        }
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                },
                _ = keepalive.tick() => {
                    if !self.frames.send(Bytes::from_static(b": keepalive\n\n")).await {
                        break;
                    }
                }
            }
        }
    }

    async fn emit_if_newer(&mut self, cursor: &mut u64, rec: &OutboxEventRecord) -> bool {
        if rec.seq <= *cursor {
            return true;
        }
        *cursor = rec.seq;
        let Some(frame) = format_sse_record(rec) else {
            return true;
        };
        self.frames.send(frame).await
    }
}

async fn fetch_outbox_batch(
    ops: &Arc<dyn OpsEventsBackend>,
    since_seq: u64,
    limit: usize,
) -> Vec<OutboxEventRecord> {
    let ops = Arc::clone(ops);
    tokio::task::spawn_blocking(move || ops.list_outbox(since_seq, limit))
        .await
        .ok()
        .and_then(std::result::Result::ok)
        .unwrap_or_default()
}

fn format_sse_record(rec: &OutboxEventRecord) -> Option<Bytes> {
    serde_json::to_string(rec).ok().map(|json_line| {
        Bytes::from(format!(
            "id: {}\nevent: cloudevent\ndata: {}\n\n",
            rec.seq, json_line
        ))
    })
}

