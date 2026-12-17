//! Bounded per-node live trace ring (`model::BoundedRing` SSOT) and `:7000` RPC wire codec.
//!
//! Live CloudEvents are best-effort and never written to controller Raft. Each node maintains a
//! fixed-capacity ring (default `16_384` events) that drops the oldest entry on overflow and
//! increments [`EVENTS_RING_DROPPED_TOTAL_METRIC`].

use super::cloudevent::{TraceCloudEvent, generate_trace_event_id};
use crate::rpc_wire::{decode_rpc_wire, encode_rpc_wire};
use model::{BoundedRing, Result, binary::Magic};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

/// Default per-node ring capacity (`16_384` CloudEvents).
pub const DEFAULT_LIVE_EVENT_RING_CAPACITY: usize = 16_384;

/// Maximum events returned in a single `:7000` poll response.
pub const MAX_LIVE_EVENTS_POLL_LIMIT: usize = 512;

/// Maximum events accepted in a single `:7000` publish batch.
pub const MAX_LIVE_EVENTS_PUBLISH_BATCH: usize = 256;

/// Canonical Prometheus counter name exported for drop-oldest ring evictions.
pub const EVENTS_RING_DROPPED_TOTAL_METRIC: &str = "events_ring_dropped_total";

/// Ring-sequenced CloudEvent envelope.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SequencedTraceEvent {
    pub seq: u64,
    pub event: TraceCloudEvent,
}

/// Request sent by the user console SSE fan-in to each agent's live event ring.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiveEventsPollRequest {
    pub account: String,
    pub namespace: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub types_glob: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub function_name: Option<String>,
    /// Resume after a previously consumed sequence in this ring incarnation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<LiveEventsCursor>,
    /// Maximum number of matching events to return (clamped to [`MAX_LIVE_EVENTS_POLL_LIMIT`]).
    pub limit: usize,
    /// When `true`, return no historical events and report `next_seq = latest_seq` to anchor a
    /// new live stream cleanly at the current ring tail.
    #[serde(default)]
    pub tail_only: bool,
}

/// Consumed sequence position in one incarnation of an agent ring.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiveEventsCursor {
    pub ring_id: String,
    pub seq: u64,
}

/// Poll reply from a single agent's live event ring.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiveEventsPollResponse {
    pub events: Vec<SequencedTraceEvent>,
    pub next_seq: u64,
    pub latest_seq: u64,
    pub ring_id: String,
    /// Position immediately before this batch's scan.
    pub start_after_seq: u64,
    /// A supplied position was invalidated by evictions or a ring restart.
    pub resume_gap: bool,
    pub dropped_total: u64,
}

/// Typed `:7000` extension RPC request for live CloudEvents ring publish/poll.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LiveEventsRpcReq {
    PublishBatch { events: Vec<TraceCloudEvent> },
    Poll(LiveEventsPollRequest),
}

/// Typed `:7000` extension RPC response for live CloudEvents ring publish/poll.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LiveEventsRpcResp {
    Published {
        accepted: u32,
        latest_seq: u64,
        dropped_total: u64,
    },
    Poll(LiveEventsPollResponse),
}

/// Encode a [`LiveEventsRpcReq`] into a BLAKE3-sealed [`Magic::LiveEventsRpcWire`] frame.
pub fn encode_live_events_req(req: &LiveEventsRpcReq) -> Result<Vec<u8>> {
    encode_rpc_wire(Magic::LiveEventsRpcWire, req)
}

/// Decode a [`LiveEventsRpcReq`] from a BLAKE3-sealed [`Magic::LiveEventsRpcWire`] frame.
pub fn decode_live_events_req(bytes: &[u8]) -> Result<LiveEventsRpcReq> {
    decode_rpc_wire(Magic::LiveEventsRpcWire, bytes)
}

/// Encode a [`LiveEventsRpcResp`] into a BLAKE3-sealed [`Magic::LiveEventsRpcWire`] frame.
pub fn encode_live_events_resp(resp: &LiveEventsRpcResp) -> Result<Vec<u8>> {
    encode_rpc_wire(Magic::LiveEventsRpcWire, resp)
}

/// Decode a [`LiveEventsRpcResp`] from a BLAKE3-sealed [`Magic::LiveEventsRpcWire`] frame.
pub fn decode_live_events_resp(bytes: &[u8]) -> Result<LiveEventsRpcResp> {
    decode_rpc_wire(Magic::LiveEventsRpcWire, bytes)
}

const LIVE_EVENT_SEGMENT_SIZE: usize = 128;
type EventSegment = Vec<Arc<SequencedTraceEvent>>;
type CompletedSegments = BoundedRing<Arc<EventSegment>>;

struct LiveEventRingInner {
    next_seq: u64,
    completed: Arc<CompletedSegments>,
    tail: Arc<EventSegment>,
}

impl LiveEventRingInner {
    fn push(&mut self, event: TraceCloudEvent, segment_size: usize) -> u64 {
        if self.tail.len() == segment_size {
            let tail =
                std::mem::replace(&mut self.tail, Arc::new(Vec::with_capacity(segment_size)));
            Arc::make_mut(&mut self.completed).push_back(tail);
        }
        let seq = self.next_seq;
        self.next_seq = seq.saturating_add(1);
        Arc::make_mut(&mut self.tail).push(Arc::new(SequencedTraceEvent { seq, event }));
        seq
    }
}

struct RingSnapshot {
    latest_seq: u64,
    dropped_total: u64,
    completed: Arc<CompletedSegments>,
    tail: Arc<EventSegment>,
}

impl RingSnapshot {
    fn events_after(&self, seq: u64) -> impl Iterator<Item = &SequencedTraceEvent> {
        self.completed
            .iter()
            .chain(std::iter::once(&self.tail))
            .skip_while(move |segment| segment.last().is_some_and(|entry| entry.seq <= seq))
            .flat_map(|segment| segment.iter().map(Arc::as_ref))
            // Boundary segments may still contain logically evicted entries.
            .skip_while(move |entry| entry.seq <= seq)
    }
}

/// Drop-oldest, bounded per-node live CloudEvent ring backed by [`BoundedRing`].
pub struct LiveEventRing {
    id: String,
    capacity: usize,
    segment_size: usize,
    inner: Mutex<LiveEventRingInner>,
    dropped_total: AtomicU64,
}

impl LiveEventRing {
    /// Create a ring with capacity `capacity.max(1)`.
    pub fn new(capacity: usize) -> Self {
        let capacity = capacity.max(1);
        let segment_size = capacity.min(LIVE_EVENT_SEGMENT_SIZE);
        Self {
            id: generate_trace_event_id(),
            capacity,
            segment_size,
            inner: Mutex::new(LiveEventRingInner {
                next_seq: 1,
                completed: Arc::new(BoundedRing::new(capacity.div_ceil(segment_size))),
                tail: Arc::new(Vec::new()),
            }),
            dropped_total: AtomicU64::new(0),
        }
    }

    /// Create a ring with the canonical `16_384`-event capacity.
    pub fn with_default_capacity() -> Self {
        Self::new(DEFAULT_LIVE_EVENT_RING_CAPACITY)
    }

    /// Maximum retained event count.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Current number of retained events.
    pub fn len(&self) -> usize {
        self.latest_seq().min(self.capacity as u64) as usize
    }

    /// Whether the ring currently contains zero events.
    pub fn is_empty(&self) -> bool {
        self.latest_seq() == 0
    }

    /// Total events evicted due to ring capacity overflow (`events_ring_dropped_total`).
    pub fn dropped_total(&self) -> u64 {
        self.dropped_total.load(Ordering::Relaxed)
    }

    /// Latest sequence number assigned by this ring (`0` if never published to).
    pub fn latest_seq(&self) -> u64 {
        self.inner.lock().next_seq.saturating_sub(1)
    }

    /// Push one CloudEvent into the ring, dropping the oldest event if at capacity.
    ///
    /// Never blocks on subscribers or I/O. Returns the monotonically increasing sequence number.
    pub fn push(&self, event: TraceCloudEvent) -> u64 {
        let mut guard = self.inner.lock();
        let seq = guard.push(event, self.segment_size);
        if seq > self.capacity as u64 {
            self.dropped_total.fetch_add(1, Ordering::Relaxed);
        }
        seq
    }

    /// Push a batch of CloudEvents under a single short lock acquisition.
    pub fn push_batch(&self, events: impl IntoIterator<Item = TraceCloudEvent>) -> (u32, u64) {
        let mut guard = self.inner.lock();
        let mut accepted = 0u32;
        let mut dropped = 0u64;
        for event in events {
            if guard.push(event, self.segment_size) > self.capacity as u64 {
                dropped = dropped.saturating_add(1);
            }
            accepted = accepted.saturating_add(1);
        }
        if dropped > 0 {
            self.dropped_total.fetch_add(dropped, Ordering::Relaxed);
        }
        (accepted, guard.next_seq.saturating_sub(1))
    }

    fn snapshot(&self) -> RingSnapshot {
        let guard = self.inner.lock();
        // Readers capture two shared references in constant time. Publishers can reuse unique
        // segments, or copy just the tail or segment references while a snapshot is in use.
        RingSnapshot {
            latest_seq: guard.next_seq.saturating_sub(1),
            dropped_total: self.dropped_total.load(Ordering::Relaxed),
            completed: Arc::clone(&guard.completed),
            tail: Arc::clone(&guard.tail),
        }
    }

    /// Poll matching events for a scoped `(account, namespace)` subscriber.
    pub fn poll(&self, req: &LiveEventsPollRequest) -> LiveEventsPollResponse {
        let snapshot = self.snapshot();
        let latest_seq = snapshot.latest_seq;
        let dropped_total = snapshot.dropped_total;
        if req.tail_only {
            return LiveEventsPollResponse {
                events: Vec::new(),
                next_seq: latest_seq,
                latest_seq,
                ring_id: self.id.clone(),
                start_after_seq: latest_seq,
                resume_gap: false,
                dropped_total,
            };
        }

        let limit = req.limit.clamp(1, MAX_LIVE_EVENTS_POLL_LIMIT);
        let oldest_after = latest_seq.saturating_sub(self.capacity as u64);
        let valid_cursor = req.after.as_ref().filter(|after| {
            after.ring_id == self.id && (oldest_after..=latest_seq).contains(&after.seq)
        });
        let start_after = valid_cursor.map_or(oldest_after, |after| after.seq);
        let resume_gap = req.after.is_some() && valid_cursor.is_none();
        let mut events = Vec::new();
        let mut truncated = false;
        let mut last_returned_seq = start_after;

        for entry in snapshot.events_after(start_after) {
            if !entry.event.matches_filter(
                &req.account,
                &req.namespace,
                req.types_glob.as_deref(),
                req.function_name.as_deref(),
            ) {
                continue;
            }
            if events.len() >= limit {
                truncated = true;
                break;
            }
            last_returned_seq = entry.seq;
            events.push(entry.clone());
        }

        let next_seq = if truncated {
            last_returned_seq
        } else {
            latest_seq
        };

        LiveEventsPollResponse {
            events,
            next_seq,
            latest_seq,
            ring_id: self.id.clone(),
            start_after_seq: start_after,
            resume_gap,
            dropped_total,
        }
    }
}
