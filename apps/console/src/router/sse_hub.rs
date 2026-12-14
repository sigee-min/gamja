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

#[cfg(test)]
mod tests {
    use super::sse::MAX_SSE_SUBSCRIBERS;
    use super::*;
    use crate::router::codec::map_error_response;
    use contracts::events::{CloudEvent, EventSeverity};
    use http::StatusCode;
    use http_body_util::BodyExt;
    use model::Error;

    struct MockEventsBackend {
        events: Mutex<Vec<OutboxEventRecord>>,
        list_calls: AtomicUsize,
    }

    impl MockEventsBackend {
        fn new() -> Self {
            Self {
                events: Mutex::new(Vec::new()),
                list_calls: AtomicUsize::new(0),
            }
        }

        fn push_range(&self, range: std::ops::RangeInclusive<u64>) {
            let mut guard = self.events.lock();
            for seq in range {
                guard.push(OutboxEventRecord {
                    seq,
                    created_at_ms: 1_700_000_000_000 + seq,
                    event: CloudEvent::new(
                        format!("evt-{seq}"),
                        "gamja-test",
                        "io.gamja.test.event",
                        1_700_000_000_000 + seq,
                        format!("subject-{seq}"),
                        EventSeverity::Info,
                        serde_json::json!({ "seq": seq }),
                    ),
                });
            }
        }

        fn calls(&self) -> usize {
            self.list_calls.load(Ordering::SeqCst)
        }
    }

    impl OpsEventsBackend for MockEventsBackend {
        fn list_outbox(&self, since_seq: u64, limit: usize) -> Result<Vec<OutboxEventRecord>> {
            self.list_calls.fetch_add(1, Ordering::SeqCst);
            let guard = self.events.lock();
            Ok(guard
                .iter()
                .filter(|rec| rec.seq > since_seq)
                .take(limit)
                .cloned()
                .collect())
        }
    }

    fn parse_frame_seq(frame: &str) -> Option<u64> {
        frame
            .lines()
            .find_map(|line| line.strip_prefix("id: "))
            .and_then(|id| id.parse::<u64>().ok())
    }

    async fn next_text_frame(body: &mut BoxBody) -> Option<String> {
        loop {
            match body.frame().await {
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data() {
                        return Some(String::from_utf8(data.to_vec()).expect("valid utf-8"));
                    }
                }
                Some(Err(never)) => match never {},
                None => return None,
            }
        }
    }

    async fn read_event_seqs(body: &mut BoxBody, count: usize) -> Vec<u64> {
        let mut seqs = Vec::with_capacity(count);
        tokio::time::timeout(Duration::from_secs(5), async {
            while seqs.len() < count {
                let frame = next_text_frame(body).await.expect("stream stayed open");
                if let Some(seq) = parse_frame_seq(&frame) {
                    seqs.push(seq);
                }
            }
        })
        .await
        .expect("timed out waiting for SSE frames");
        seqs
    }

    async fn wait_for_poller_state(hub: &OutboxSseHub, expected: bool) {
        tokio::time::timeout(Duration::from_secs(2), async {
            while hub.poller_running.load(Ordering::SeqCst) != expected {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for poller_running == {expected}"));
    }

    #[tokio::test]
    async fn multi_subscriber_shares_single_poller_and_delivers_ordered_events() {
        let backend = Arc::new(MockEventsBackend::new());
        let (_stop, stopping) = watch::channel(false);
        let hub = Arc::new(OutboxSseHub::with_intervals(
            Arc::clone(&backend) as Arc<dyn OpsEventsBackend>,
            stopping,
            Duration::from_millis(25),
            Duration::from_millis(60),
        ));

        let mut bodies = Vec::new();
        for _ in 0..10 {
            let resp = hub.subscribe(0).expect("subscribe");
            assert_eq!(resp.status(), StatusCode::OK);
            let mut body = resp.into_body();
            let first = tokio::time::timeout(Duration::from_secs(2), next_text_frame(&mut body))
                .await
                .expect("connected timeout")
                .expect("connected frame");
            assert_eq!(first, ": connected\n\n");
            bodies.push(body);
        }
        assert_eq!(hub.active_subscribers.load(Ordering::SeqCst), 10);
        wait_for_poller_state(&hub, true).await;

        let calls_before = backend.calls();
        backend.push_range(1..=5);

        for body in &mut bodies {
            assert_eq!(read_event_seqs(body, 5).await, vec![1, 2, 3, 4, 5]);
        }

        // Verify a single shared poller serves all 10 subscribers (call count independent of 10).
        let delta_calls = backend.calls().saturating_sub(calls_before);
        assert!(
            delta_calls <= 5,
            "expected O(1) shared poller calls for 10 subscribers, got {delta_calls}"
        );

        // Verify keepalive arrives and stream remains live across multiple intervals.
        let mut saw_keepalive = false;
        tokio::time::timeout(Duration::from_secs(2), async {
            while !saw_keepalive {
                let frame = next_text_frame(&mut bodies[0])
                    .await
                    .expect("live stream must stay open");
                if frame == ": keepalive\n\n" {
                    saw_keepalive = true;
                }
            }
        })
        .await
        .expect("timed out waiting for keepalive frame");

        backend.push_range(6..=8);
        for body in &mut bodies {
            assert_eq!(read_event_seqs(body, 3).await, vec![6, 7, 8]);
        }
    }

    #[tokio::test]
    async fn once_mode_completes_immediately_without_starting_poller() {
        let backend = Arc::new(MockEventsBackend::new());
        backend.push_range(1..=3);
        let (_stop, stopping) = watch::channel(false);
        let hub = Arc::new(OutboxSseHub::with_intervals(
            Arc::clone(&backend) as Arc<dyn OpsEventsBackend>,
            stopping,
            Duration::from_millis(25),
            Duration::from_secs(15),
        ));

        let resp = hub.snapshot_once(0).await.expect("once snapshot");
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = resp
            .into_body()
            .collect()
            .await
            .expect("collect")
            .to_bytes();
        let text = String::from_utf8(bytes.to_vec()).expect("utf-8");
        assert!(text.contains("id: 1\nevent: cloudevent\n"));
        assert!(text.contains("id: 2\nevent: cloudevent\n"));
        assert!(text.contains("id: 3\nevent: cloudevent\n"));
        assert!(!hub.poller_running.load(Ordering::SeqCst));
        assert_eq!(hub.active_subscribers.load(Ordering::SeqCst), 0);
        assert_eq!(backend.calls(), 1);

        let empty_resp = hub.snapshot_once(3).await.expect("empty once snapshot");
        let empty_bytes = empty_resp
            .into_body()
            .collect()
            .await
            .expect("collect")
            .to_bytes();
        assert_eq!(empty_bytes.as_ref(), b": connected\n\n");
    }

    #[tokio::test]
    async fn max_subscribers_fails_closed_with_429_and_releases_on_drop() {
        let backend = Arc::new(MockEventsBackend::new());
        let (_stop, stopping) = watch::channel(false);
        let hub = Arc::new(OutboxSseHub::with_intervals(
            Arc::clone(&backend) as Arc<dyn OpsEventsBackend>,
            stopping,
            Duration::from_millis(50),
            Duration::from_secs(15),
        ));

        let mut streams = Vec::with_capacity(MAX_SSE_SUBSCRIBERS);
        for _ in 0..MAX_SSE_SUBSCRIBERS {
            streams.push(hub.subscribe(0).expect("within cap"));
        }
        assert_eq!(
            hub.active_subscribers.load(Ordering::SeqCst),
            MAX_SSE_SUBSCRIBERS
        );

        let err = hub
            .subscribe(0)
            .expect_err("129th subscriber must fail closed");
        assert!(matches!(err, Error::ResourceExhausted(_)));
        assert_eq!(
            map_error_response(&err).status(),
            StatusCode::TOO_MANY_REQUESTS
        );

        let snapshot = hub
            .snapshot_once(0)
            .await
            .expect("snapshot needs no stream permit");
        assert_eq!(snapshot.status(), StatusCode::OK);
        for response in [&snapshot, &streams[0]] {
            assert_eq!(
                response.headers()["content-type"],
                "text/event-stream; charset=utf-8"
            );
            assert_eq!(response.headers()["cache-control"], "no-store");
            assert_eq!(response.headers()["x-content-type-options"], "nosniff");
        }
        assert_eq!(
            hub.active_subscribers.load(Ordering::SeqCst),
            MAX_SSE_SUBSCRIBERS
        );

        // Dropping one stream frees a slot synchronously.
        streams.pop();
        assert_eq!(
            hub.active_subscribers.load(Ordering::SeqCst),
            MAX_SSE_SUBSCRIBERS - 1
        );
        let replacement = hub.subscribe(0).expect("slot freed after drop");
        streams.push(replacement);

        drop(streams);
        assert_eq!(hub.active_subscribers.load(Ordering::SeqCst), 0);
        wait_for_poller_state(&hub, false).await;
    }

    #[tokio::test]
    async fn poller_stops_on_disconnect_and_restarts_cleanly_for_later_subscriber() {
        let backend = Arc::new(MockEventsBackend::new());
        backend.push_range(1..=2);
        let (_stop, stopping) = watch::channel(false);
        let hub = Arc::new(OutboxSseHub::with_intervals(
            Arc::clone(&backend) as Arc<dyn OpsEventsBackend>,
            stopping,
            Duration::from_millis(20),
            Duration::from_secs(15),
        ));

        let mut first = hub.subscribe(0).expect("first").into_body();
        assert_eq!(read_event_seqs(&mut first, 2).await, vec![1, 2]);
        assert!(hub.poller_running.load(Ordering::SeqCst));

        // Disconnect last subscriber: poller must stop automatically.
        drop(first);
        wait_for_poller_state(&hub, false).await;
        let idle_calls = backend.calls();
        tokio::time::sleep(Duration::from_millis(90)).await;
        assert_eq!(
            backend.calls(),
            idle_calls,
            "idle hub must perform zero polls while no subscribers are connected"
        );

        // New events arrive while idle; a later subscriber restarts the poller cleanly.
        backend.push_range(3..=4);
        let mut resumed = hub.subscribe(2).expect("resumed").into_body();
        assert_eq!(read_event_seqs(&mut resumed, 2).await, vec![3, 4]);
        assert!(hub.poller_running.load(Ordering::SeqCst));

        // Another subscriber asking from seq=0 receives full replay without gaps/dupes.
        let mut replayed = hub.subscribe(0).expect("replayed").into_body();
        assert_eq!(read_event_seqs(&mut replayed, 4).await, vec![1, 2, 3, 4]);

        drop(resumed);
        drop(replayed);
        wait_for_poller_state(&hub, false).await;
    }

    #[tokio::test]
    async fn replay_eviction_catchup_lag_recovery_and_shutdown_close_cleanly() {
        let backend = Arc::new(MockEventsBackend::new());
        let (stop, stopping) = watch::channel(false);
        let hub = Arc::new(OutboxSseHub::with_intervals(
            Arc::clone(&backend) as Arc<dyn OpsEventsBackend>,
            stopping,
            Duration::from_millis(10),
            Duration::from_secs(15),
        ));

        // Open a slow subscriber that does not drain while > BROADCAST_CAPACITY events publish.
        let mut slow = hub.subscribe(0).expect("slow").into_body();
        assert_eq!(
            next_text_frame(&mut slow).await.as_deref(),
            Some(": connected\n\n")
        );

        // Publish 300 events (> REPLAY_CAPACITY=128 and > BROADCAST_CAPACITY=256) in batches.
        backend.push_range(1..=300);
        tokio::time::timeout(Duration::from_secs(5), async {
            while hub.high_water_seq.load(Ordering::Acquire) < 300 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("poller advances high_water_seq to 300");
        assert!(hub.replay_evicted.load(Ordering::Acquire));

        // One catch-up batch cannot bridge the gap to the retained tail.
        let mut late = hub.subscribe(0).expect("late").into_body();
        tokio::time::timeout(Duration::from_secs(5), async {
            assert_eq!(next_text_frame(&mut late).await.unwrap(), ": connected\n\n");
            for expected in 1..=64 {
                let frame = next_text_frame(&mut late).await.unwrap();
                assert_eq!(parse_frame_seq(&frame), Some(expected));
            }
            assert_eq!(
                next_text_frame(&mut late).await.unwrap(),
                "event: resync\ndata: {\"after_seq\":64,\"resume_seq\":173}\n\n"
            );
            for expected in 173..=300 {
                let frame = next_text_frame(&mut late).await.unwrap();
                assert_eq!(parse_frame_seq(&frame), Some(expected));
            }
        })
        .await
        .expect("gap signal and ordered replay tail");

        // Catch-up reaches exactly to the replay boundary with no gap or overlap.
        let mut bridged = hub.subscribe(108).expect("bridged").into_body();
        tokio::time::timeout(Duration::from_secs(5), async {
            assert_eq!(
                next_text_frame(&mut bridged).await.unwrap(),
                ": connected\n\n"
            );
            for expected in 109..=300 {
                let frame = next_text_frame(&mut bridged).await.unwrap();
                assert_eq!(parse_frame_seq(&frame), Some(expected));
            }
        })
        .await
        .expect("catch-up bridges the replay boundary without a resync frame");
        drop(bridged);

        // Slow subscriber recovers from RecvError::Lagged and continues receiving live events.
        backend.push_range(301..=302);
        let mut saw_live_302 = false;
        let mut prev_seq = 0;
        tokio::time::timeout(Duration::from_secs(5), async {
            while !saw_live_302 {
                let frame = next_text_frame(&mut slow).await.expect("slow stream open");
                if let Some(seq) = parse_frame_seq(&frame) {
                    assert!(seq > prev_seq, "sequences must stay strictly monotonic");
                    prev_seq = seq;
                    if seq == 302 {
                        saw_live_302 = true;
                    }
                }
            }
        })
        .await
        .expect("slow subscriber must recover and receive live seq 302");

        // Shutdown closes streams and stops the shared poller cleanly.
        let _ = stop.send(true);
        tokio::time::timeout(Duration::from_secs(2), async {
            while next_text_frame(&mut late).await.is_some() {}
            while next_text_frame(&mut slow).await.is_some() {}
        })
        .await
        .expect("streams must close promptly on shutdown");
        assert_eq!(hub.active_subscribers.load(Ordering::SeqCst), 0);
        drop((late, slow));
        assert_eq!(hub.active_subscribers.load(Ordering::SeqCst), 0);
        wait_for_poller_state(&hub, false).await;
    }
}
